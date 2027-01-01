"""Offline readers for mobile packages, used by ``raven.active.tools.mobile``.

``archive`` reads zip entries in memory with hard limits, ``axml`` decodes compiled Android XML
and resources, ``dex`` reads Dalvik code, ``native`` reads ELF / Mach-O / Hermes files, and
``android`` / ``ios`` turn them into an inventory and findings. Nothing here opens a socket,
writes a file or starts a process.
"""
