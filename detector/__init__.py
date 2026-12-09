"""Facts-first smishing detector (v2).

The LLM reports facts; code decides. Nothing in this package fetches a message
URL, and nothing in it writes message text into the git tree: every data
artefact goes to the gitignored ``detector/artifacts/`` directory.
"""

__version__ = "2.0.0"
