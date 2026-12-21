"""Driver service install/start/stop/uninstall helpers."""

from __future__ import annotations

import os

from . import winapi


class ServiceError(RuntimeError):
    pass


def service_install(name: str, sys_path: str, display: str = None) -> None:
    """Create a kernel driver service pointing at `sys_path`."""
    scm = winapi.open_sc_manager()
    try:
        h = winapi.create_service(scm, name, display or name, sys_path)
        winapi.close_service_handle(h)
    finally:
        winapi.close_service_handle(scm)


def service_start(name: str) -> None:
    scm = winapi.open_sc_manager()
    try:
        h = winapi.open_service(scm, name)
        try:
            winapi.start_service(h)
        finally:
            winapi.close_service_handle(h)
    finally:
        winapi.close_service_handle(scm)


def service_stop(name: str) -> None:
    scm = winapi.open_sc_manager()
    try:
        h = winapi.open_service(scm, name)
        try:
            winapi.stop_service(h)
        finally:
            winapi.close_service_handle(h)
    finally:
        winapi.close_service_handle(scm)


def service_uninstall(name: str) -> None:
    """Mark the service for deletion and close handles."""
    scm = winapi.open_sc_manager()
    try:
        h = winapi.open_service(scm, name)
        try:
            winapi.delete_service(h)
        finally:
            winapi.close_service_handle(h)
    finally:
        winapi.close_service_handle(scm)


def service_exists(name: str) -> bool:
    scm = winapi.open_sc_manager()
    try:
        try:
            h = winapi.open_service(scm, name)
            winapi.close_service_handle(h)
            return True
        except OSError:
            return False
    finally:
        winapi.close_service_handle(scm)
