"""What changed in a local git clone, read as data: see :mod:`raven.active.tools.patchdiff`.

``objects`` reads the object store itself and never starts the git program, ``diff`` compares texts and reads
patch files, ``code`` finds functions and their shape, ``signals`` names the security-relevant part of a change,
``survey`` compares two versions and mines the history.
"""
