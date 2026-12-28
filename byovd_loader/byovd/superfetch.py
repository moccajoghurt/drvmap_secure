"""Superfetch PFN metadata and VA-to-PA walks, without Windows PTE writes.

Returned addresses are read for comparison only. A later physical write must
use freshly queried PFNs plus a virtual-content guard; the snapshot alone is
not permission to write a page table.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import winapi

PAGE_SIZE = 0x1000
PA_MASK = 0x000FFFFFFFFFF000
PRESENT_OR_TRANSITION = 0x101
LARGE_PAGE = 0x80


class TranslationError(RuntimeError):
    pass


@dataclass(frozen=True)
class PfnPage:
    pfn: int
    use: int
    list: int
    va: int | None
    page_directory_base: int | None
    unique_process_key: int


class MemoryTranslation:
    def __init__(self, pages: dict[int, PfnPage]):
        self.pages = pages

    @classmethod
    def from_superfetch(cls) -> "MemoryTranslation":
        winapi.enable_profile_privilege()
        try:
            ranges = winapi.query_memory_ranges(2)
        except OSError:
            ranges = winapi.query_memory_ranges(1)
        pages: dict[int, PfnPage] = {}
        for base, count in ranges:
            for index, entry in enumerate(winapi.query_pfn_range(base, count)):
                if entry.pfn != base + index:
                    raise TranslationError("PFN reply changed request ordering")
                if entry.va is not None:
                    if entry.pfn in pages:
                        raise TranslationError("duplicate PFN translation")
                    pages[entry.pfn] = PfnPage(
                        entry.pfn, entry.use, entry.list, entry.va,
                        entry.page_directory_base if entry.use == 3 else None,
                        entry.unique_process_key,
                    )
        if not pages:
            raise TranslationError("Superfetch returned no mapped PFNs")
        return cls(pages)

    def physical_address(self, va: int) -> int:
        if not 0 <= va < (1 << 64):
            raise ValueError("VA outside uint64")
        page = self.pages.get(va & ~0xfff)
        if page is None or page.va != va & ~0xfff:
            raise TranslationError(f"VA {va:#x} is absent from the PFN snapshot")
        return page.pfn * PAGE_SIZE + (va & (PAGE_SIZE - 1))

    def root_candidates(self) -> list[int]:
        return sorted({page.page_directory_base for page in self.pages.values()
                       if page.use == 3 and page.page_directory_base not in (None, 0)})

    def walk(self, db, roots: list[int], va: int) -> int:
        """Match the root against a known target, never choose it by shape."""
        errors = []
        for root in roots:
            pa = root
            try:
                for shift in (39, 30, 21):
                    value = int.from_bytes(
                        db.physical_read(pa + ((va >> shift) & 0x1ff) * 8, 8),
                        "little")
                    if not value & PRESENT_OR_TRANSITION:
                        raise TranslationError("not present")
                    pa = value & PA_MASK
                    if value & LARGE_PAGE:
                        return (pa & ~((1 << shift) - 1)) | (va & ((1 << shift) - 1))
                value = int.from_bytes(
                    db.physical_read(pa + ((va >> 12) & 0x1ff) * 8, 8), "little")
                if not value & PRESENT_OR_TRANSITION:
                    raise TranslationError("not present")
                return (value & PA_MASK) + (va & 0xfff)
            except OSError as error:
                errors.append(error)
        if errors:
            raise TranslationError("physical page-table walk rejected all roots") from errors[0]
        raise TranslationError("no supplied root mapped the requested VA")

    def invalidate(self, pa: int, expected_virtual_address: int, reader) -> None:
        raise TranslationError(
            "Pa2Va requires a second same-moment PFN query and a virtual-content proof")
