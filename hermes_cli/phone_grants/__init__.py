"""Experimental phone viewing grants, not connected to admission.

``store`` is the original process-local model. ``sqlite_store`` is a shared
ledger, but neither authenticates its caller. Trusted server-side principal
binding and stream revalidation are required before either can authorize access.
"""
