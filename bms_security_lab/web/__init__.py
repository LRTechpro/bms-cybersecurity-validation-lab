"""Web delivery layer for the BMS cybersecurity validation lab.

This package contains the Flask dashboard and JSON API that present the
evidence produced by the existing validation engine. Nothing in this
package executes security logic of its own: it reads the hash-chained
evidence written by ``bms_security_lab.campaign_builder`` and renders it.

Keeping the web layer separate from the engine means the campaign can
still be run entirely from the command line, exactly as before, and the
dashboard is simply another consumer of the same evidence files.
"""
