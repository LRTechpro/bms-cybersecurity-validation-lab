"""Flask dashboard and JSON API for the BMS validation lab.

ROUTES
------
    GET  /                       The dashboard page (server-rendered shell).
    GET  /api/health             Liveness/readiness probe for Docker and K8s.
    GET  /api/summary            Campaign KPIs, categories, findings.
    GET  /api/evidence           Everything in /api/summary plus all records.
    GET  /api/evidence/download  The raw campaign_evidence.json file.
    POST /api/run                Run or resume the local simulated campaign.

DESIGN NOTES
------------
The app holds no security logic. It is a read layer over evidence produced by
the validation engine, plus one carefully constrained action (run the local
simulation). Every error path returns JSON with an explicit ``error`` key so
the browser can show a useful message instead of an empty panel.

The app is built with a factory function (``create_app``) so tests can build
an isolated instance pointed at a temporary evidence directory without
touching the real one.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request, send_file

from .evidence_service import (
    CampaignService,
    EvidenceCorruptError,
    EvidenceUnavailableError,
)

# Hard ceiling on request body size. The API takes no uploads, so anything
# large is either a mistake or an attempt to exhaust memory.
MAX_CONTENT_LENGTH = 16 * 1024


def create_app(evidence_dir: str | Path | None = None) -> Flask:
    """Build the Flask app.

    Args:
        evidence_dir: Override the evidence directory. Tests use this to work
            in a temporary directory. Production leaves it None so the
            BMS_EVIDENCE_DIR environment variable decides.
    """
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
    # Pretty-printing JSON costs bytes on every response and helps nobody here,
    # since the dashboard parses it and the download endpoint serves the
    # already-formatted file from disk.
    app.config["JSONIFY_PRETTYPRINT_REGULAR"] = False

    service = CampaignService(Path(evidence_dir) if evidence_dir else None)
    app.config["CAMPAIGN_SERVICE"] = service

    # ------------------------------------------------------------------
    # Security headers
    # ------------------------------------------------------------------
    @app.after_request
    def _security_headers(response):
        """Apply defensive headers to every response.

        The Content-Security-Policy is deliberately strict: this dashboard
        loads no third-party scripts, fonts, or stylesheets, so everything is
        restricted to 'self'. 'unsafe-inline' is NOT granted; the page uses an
        external stylesheet and an external script file only.
        """
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        return response

    # ------------------------------------------------------------------
    # Dashboard page
    # ------------------------------------------------------------------
    @app.get("/")
    def dashboard():
        """Render the dashboard shell.

        The page is rendered empty and populated by fetch() calls to the API.
        That keeps one source of truth for the numbers: whatever /api/evidence
        returns is exactly what the page shows.
        """
        return render_template("index.html")

    # ------------------------------------------------------------------
    # API: health
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def health():
        """Report process liveness and whether evidence is readable.

        Returns 200 whenever the process can serve traffic. Evidence being
        absent is reported in the body but is NOT a 503: a fresh container
        with an empty volume is healthy, it simply has not run yet. Making
        this a failure would crash-loop the pod before anyone could press
        the Run button.
        """
        evidence_state = "available"
        detail = None
        try:
            snapshot = service.load_snapshot()
            evidence_state = "available"
            detail = {
                "records": snapshot.completed_cases,
                "chain_verified": snapshot.chain_verified,
                "source": snapshot.source,
            }
        except EvidenceUnavailableError:
            evidence_state = "absent"
        except EvidenceCorruptError:
            evidence_state = "corrupt"

        return jsonify(
            {
                "status": "ok",
                "service": "bms-cybersecurity-validation-lab",
                "evidence": evidence_state,
                "evidence_detail": detail,
                "campaign_running": service.is_running,
                "simulation_only": True,
            }
        ), 200

    # ------------------------------------------------------------------
    # API: summary and evidence
    # ------------------------------------------------------------------
    @app.get("/api/summary")
    def summary():
        """Return campaign KPIs without the full record list."""
        try:
            return jsonify(service.load_snapshot().summary_dict()), 200
        except EvidenceUnavailableError as error:
            return _error(
                "evidence_unavailable",
                str(error),
                "Run the campaign to generate evidence.",
                404,
            )
        except EvidenceCorruptError as error:
            return _error(
                "evidence_corrupt",
                str(error),
                "The hash chain did not verify. The evidence may have been "
                "altered after it was written.",
                409,
            )

    @app.get("/api/evidence")
    def evidence():
        """Return KPIs plus every evidence record for the results table."""
        try:
            return jsonify(service.load_snapshot().full_dict()), 200
        except EvidenceUnavailableError as error:
            return _error(
                "evidence_unavailable",
                str(error),
                "Run the campaign to generate evidence.",
                404,
            )
        except EvidenceCorruptError as error:
            return _error(
                "evidence_corrupt",
                str(error),
                "The hash chain did not verify. The evidence may have been "
                "altered after it was written.",
                409,
            )

    @app.get("/api/evidence/download")
    def download_evidence():
        """Serve campaign_evidence.json as a file download."""
        try:
            path = service.evidence_json_path()
        except EvidenceUnavailableError as error:
            return _error(
                "evidence_unavailable",
                str(error),
                "Run the campaign to generate a downloadable report.",
                404,
            )
        return send_file(
            path,
            mimetype="application/json",
            as_attachment=True,
            download_name="bms_campaign_evidence.json",
        )

    # ------------------------------------------------------------------
    # API: run the campaign
    # ------------------------------------------------------------------
    @app.post("/api/run")
    def run_campaign():
        """Run or resume the authorized local simulation.

        This endpoint takes no parameters from the caller. The campaign it
        runs is fixed in code (``bms_security_lab.main``), so there is no path
        by which an HTTP request can influence what gets executed.

        Concurrency is handled by the service: a second request arriving
        during a run gets 409 rather than starting a parallel run that would
        corrupt the evidence chain.
        """
        result = service.run_campaign()

        if not result.get("started"):
            reason = result.get("reason")
            status_code = 409 if reason == "already_running" else 403
            return _error(
                reason or "run_refused",
                result.get("message", "Campaign run was not started."),
                None,
                status_code,
            )

        if result.get("exit_code") != 0:
            return (
                jsonify(
                    {
                        "error": "campaign_failed",
                        "message": "The campaign process exited with an error.",
                        "exit_code": result.get("exit_code"),
                        "stderr": result.get("stderr", ""),
                    }
                ),
                500,
            )

        return jsonify(
            {
                "started": True,
                "exit_code": 0,
                "finished_at": result.get("finished_at"),
                "output": result.get("stdout", ""),
            }
        ), 200

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------
    # NOTE: the handler parameters below are named ``exc`` rather than
    # ``_error``. Naming them ``_error`` would shadow the module-level
    # ``_error()`` helper inside the handler body and raise a TypeError at the
    # exact moment the app is trying to report a problem.
    @app.errorhandler(404)
    def not_found(exc):  # noqa: ARG001 - Flask passes the exception in.
        if request.path.startswith("/api/"):
            return _error("not_found", f"No API route matches {request.path}.", None, 404)
        return render_template("index.html"), 404

    @app.errorhandler(500)
    def server_error(exc):  # noqa: ARG001 - Flask passes the exception in.
        return _error(
            "internal_error",
            "The server encountered an unexpected error.",
            None,
            500,
        )

    return app


def _error(
    code: str,
    message: str,
    hint: str | None,
    status: int,
) -> tuple[Any, int]:
    """Build a consistent JSON error body.

    Every failure the API can produce comes through here, so the browser only
    has to understand one error shape.
    """
    payload: dict[str, Any] = {"error": code, "message": message}
    if hint:
        payload["hint"] = hint
    return jsonify(payload), status


# Module-level app for WSGI servers (gunicorn bms_security_lab.web.app:app)
app = create_app()


if __name__ == "__main__":
    # Local development entry point only. Production uses gunicorn; see the
    # Dockerfile. Debug stays off so a traceback is never served to a browser.
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="127.0.0.1", port=port, debug=False)
