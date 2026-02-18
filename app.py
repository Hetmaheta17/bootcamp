"""
app.py - Main Flask Application for Network Threat AI System
Provides:
- SOC Dashboard (dark theme)
- REST API for live data
- PDF report download endpoint
- Basic HTTP authentication
- Auto-refresh via AJAX polling
- Real-time packet processing pipeline
"""

import os
import json
import logging
import threading
import time
import hashlib
import secrets
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, render_template, jsonify, request,
    send_file, abort, session, redirect, url_for, g
)

# ── Logging Setup ──────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler("system.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ── App Initialization ─────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB upload limit

# ── Import System Modules ──────────────────────────────────────────────
from database import initialize_database, get_dashboard_stats, get_recent_packets, get_all_incidents, get_incident_by_id, update_incident_status, insert_packet
from packet_capture import synthetic_generator, get_capture_stats, get_packet_batch
from feature_engineering import build_feature_dataframe, get_feature_names, extract_feature_vector
from ml_engine import ml_engine
from agent_orchestrator import orchestrator
from risk_engine import calculate_risk_score, get_risk_breakdown
from report_generator import generate_incident_pdf

# ── Initialize Database ────────────────────────────────────────────────
initialize_database()

# ── Simple User Store (production: use database + proper hashing) ──────
def _hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

USERS = {
    os.getenv("SOC_USERNAME", "admin"): _hash_password(os.getenv("SOC_PASSWORD", "SOCadmin123!"))
}

# ── Authentication ─────────────────────────────────────────────────────
def login_required(f):
    """Decorator to require authentication for protected routes."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def api_auth_required(f):
    """Decorator for API endpoint authentication via session or API key."""
    @wraps(f)
    def decorated(*args, **kwargs):
        # Allow session-based auth
        if session.get("authenticated"):
            return f(*args, **kwargs)
        # Allow API key auth via header
        api_key = request.headers.get("X-API-Key", "")
        if api_key and api_key == os.getenv("API_KEY", ""):
            return f(*args, **kwargs)
        return jsonify({"error": "Unauthorized"}), 401
    return decorated


# ── Background Processing Thread ──────────────────────────────────────
processing_active = False
processing_thread = None
processing_stats = {"processed": 0, "incidents": 0, "errors": 0}


def _processing_worker():
    """
    Background thread: continuously processes packets from queue through ML pipeline.
    Runs at ~10 Hz (process batch every 100ms).
    """
    global processing_stats
    logger.info("Background processing thread started.")

    while processing_active:
        try:
            # Get batch from queue
            packets = get_packet_batch(batch_size=20)
            if packets:
                for pkt in packets:
                    try:
                        src_ip = pkt.get("source_ip", "0.0.0.0")
                        fvec = extract_feature_vector(pkt, src_ip)

                        # ML Prediction
                        ml_result = ml_engine.predict_single(pkt)
                        processing_stats["processed"] += 1

                        # Only process anomalies through full agent pipeline
                        if ml_result.get("label") in ["Suspicious", "Malicious"]:
                            report = orchestrator.process_anomaly(pkt, fvec, ml_result)
                            if report:
                                processing_stats["incidents"] += 1
                        else:
                            # Store normal packets too
                            insert_packet({
                                **pkt,
                                "anomaly_score": ml_result.get("anomaly_score", 0.0),
                                "label": "Normal"
                            })

                    except Exception as e:
                        processing_stats["errors"] += 1
                        logger.debug(f"Packet processing error: {e}")

        except Exception as e:
            logger.error(f"Processing worker error: {e}")

        time.sleep(0.1)  # 100ms poll interval

    logger.info("Background processing thread stopped.")


# ── System Startup ─────────────────────────────────────────────────────
def start_system():
    """Initialize ML models and start background processing."""
    global processing_active, processing_thread

    # Train models with synthetic data if not already trained
    if not ml_engine.is_trained:
        logger.info("No trained model found. Training with synthetic data...")
        ml_engine.quick_train_with_synthetic_data()

    # Choose capture mode: REAL or SYNTHETIC
    capture_mode = os.getenv("CAPTURE_MODE", "REAL").upper()
    
    if capture_mode == "REAL":
        # REAL NETWORK CAPTURE MODE
        interface = os.getenv("CAPTURE_INTERFACE", "")
        
        # Auto-detect network interface if not specified
        if not interface:
            interface = _detect_network_interface()
        
        if interface:
            logger.info(f"Starting REAL packet capture on interface: {interface}")
            logger.warning("⚠️  Packet capture requires root/admin privileges!")
            logger.warning("⚠️  Run with: sudo python app.py")
            
            # Import here to avoid issues if scapy not installed
            try:
                import packet_capture
                success = packet_capture.start_packet_capture(interface=interface)
                if success:
                    logger.info(f"✅ LIVE CAPTURE ACTIVE on {interface}")
                else:
                    logger.error("❌ Failed to start live capture. Falling back to SYNTHETIC mode.")
                    logger.info("💡 Set CAPTURE_MODE=SYNTHETIC in .env to suppress this warning")
                    synthetic_generator.start(rate=0.05)
            except PermissionError:
                logger.error("❌ PERMISSION DENIED - Need root/admin privileges")
                logger.info("💡 Linux/Mac: Run with 'sudo python app.py'")
                logger.info("💡 Windows: Run Command Prompt as Administrator")
                logger.info("💡 Or set CAPTURE_MODE=SYNTHETIC in .env for demo mode")
                logger.info("⏳ Falling back to SYNTHETIC mode...")
                synthetic_generator.start(rate=0.05)
            except Exception as e:
                logger.error(f"❌ Capture failed: {e}")
                logger.info("⏳ Falling back to SYNTHETIC mode...")
                synthetic_generator.start(rate=0.05)
        else:
            logger.warning("⚠️  No network interface detected!")
            logger.info("💡 Manually set CAPTURE_INTERFACE in .env (e.g., eth0, wlan0, en0)")
            logger.info("⏳ Starting SYNTHETIC mode for demo...")
            synthetic_generator.start(rate=0.05)
    else:
        # SYNTHETIC MODE (demo/testing)
        logger.info("📊 Starting SYNTHETIC traffic generator (demo mode)")
        logger.info("💡 Set CAPTURE_MODE=REAL in .env to capture real network traffic")
        synthetic_generator.start(rate=0.05)  # 20 pps

    # Start background processing
    processing_active = True
    processing_thread = threading.Thread(
        target=_processing_worker, daemon=True, name="ProcessingThread"
    )
    processing_thread.start()
    logger.info("✅ System startup complete.")


def _detect_network_interface():
    """Auto-detect the primary network interface."""
    try:
        import psutil
        # Get all network interfaces
        ifaces = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        
        # Priority order: eth0, wlan0, en0, first active interface
        priority = ['eth0', 'ens33', 'wlan0', 'wlp', 'en0', 'Wi-Fi', 'Ethernet']
        
        # Try priority interfaces first
        for name in priority:
            for iface in ifaces.keys():
                if name.lower() in iface.lower() and stats.get(iface, None) and stats[iface].isup:
                    logger.info(f"🔍 Auto-detected interface: {iface}")
                    return iface
        
        # Fallback: return first active interface
        for iface, stat in stats.items():
            if stat.isup and iface != 'lo':  # Skip loopback
                logger.info(f"🔍 Auto-detected interface: {iface}")
                return iface
                
    except ImportError:
        logger.warning("⚠️  psutil not installed. Cannot auto-detect interface.")
        logger.info("💡 Install with: pip install psutil")
    except Exception as e:
        logger.warning(f"⚠️  Interface detection failed: {e}")
    
    # Last resort: try common names
    common = ['eth0', 'wlan0', 'en0']
    logger.info(f"💡 Trying common interface names: {common}")
    return common[0]


# ─────────────────────────────────────────────────────────────────────
# AUTH ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    """Login page with basic form authentication."""
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Sanitize inputs
        if len(username) > 50 or len(password) > 100:
            error = "Invalid credentials"
        elif username in USERS and USERS[username] == _hash_password(password):
            session["authenticated"] = True
            session["username"] = username
            logger.info(f"Successful login: {username}")
            return redirect(url_for("dashboard"))
        else:
            error = "Invalid username or password"
            logger.warning(f"Failed login attempt for: {username}")

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    """Clear session and redirect to login."""
    session.clear()
    return redirect(url_for("login"))


# ─────────────────────────────────────────────────────────────────────
# DASHBOARD ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/")
@login_required
def dashboard():
    """Main SOC dashboard."""
    return render_template("dashboard.html", username=session.get("username", "analyst"))


@app.route("/incidents")
@login_required
def incidents_page():
    """Incident history page."""
    return render_template("incidents.html")


@app.route("/incident/<incident_id>")
@login_required
def incident_detail(incident_id):
    """Detailed incident view."""
    # Sanitize incident_id
    incident_id = str(incident_id)[:50]
    incident = get_incident_by_id(incident_id)
    if not incident:
        abort(404)
    return render_template("incident_detail.html", incident=incident)


# ─────────────────────────────────────────────────────────────────────
# REST API ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/api/stats")
@api_auth_required
def api_stats():
    """Dashboard statistics endpoint - auto-refreshed every 5 seconds."""
    try:
        stats = get_dashboard_stats()
        capture_stats = get_capture_stats()
        orch_stats = orchestrator.get_orchestrator_stats()

        return jsonify({
            "status": "ok",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "dashboard": stats,
            "capture": capture_stats,
            "processing": processing_stats,
            "orchestrator": orch_stats
        })
    except Exception as e:
        logger.error(f"Stats API error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/packets")
@api_auth_required
def api_packets():
    """Recent packets for live packet table."""
    try:
        limit = min(int(request.args.get("limit", 50)), 200)
        packets = get_recent_packets(limit=limit)
        return jsonify({"status": "ok", "data": packets, "count": len(packets)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incidents")
@api_auth_required
def api_incidents():
    """Incident history endpoint."""
    try:
        limit = min(int(request.args.get("limit", 50)), 500)
        incidents = get_all_incidents(limit=limit)
        return jsonify({"status": "ok", "data": incidents, "count": len(incidents)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incident/<incident_id>")
@api_auth_required
def api_incident_detail(incident_id: str):
    """Single incident detail endpoint."""
    try:
        incident_id = str(incident_id)[:50]
        incident = get_incident_by_id(incident_id)
        if not incident:
            return jsonify({"status": "not_found"}), 404
        return jsonify({"status": "ok", "data": incident})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incident/<incident_id>/status", methods=["POST"])
@api_auth_required
def api_update_incident_status(incident_id: str):
    """Update incident status."""
    try:
        incident_id = str(incident_id)[:50]
        data = request.get_json()
        if not data or "status" not in data:
            return jsonify({"error": "Missing status field"}), 400

        allowed_statuses = ["Open", "Investigating", "Resolved", "False_Positive"]
        status = data["status"]
        if status not in allowed_statuses:
            return jsonify({"error": f"Invalid status. Must be one of: {allowed_statuses}"}), 400

        update_incident_status(incident_id, status)
        return jsonify({"status": "ok", "incident_id": incident_id, "new_status": status})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/analyze", methods=["POST"])
@api_auth_required
def api_analyze():
    """
    REST API for remote packet ingestion and analysis.
    Accepts JSON packet data and runs through full pipeline.
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No JSON data provided"}), 400

        # Validate required fields
        required = ["source_ip", "destination_ip", "protocol"]
        missing = [f for f in required if f not in data]
        if missing:
            return jsonify({"error": f"Missing fields: {missing}"}), 400

        # Sanitize inputs
        packet = {
            "source_ip": str(data.get("source_ip", ""))[:45],
            "destination_ip": str(data.get("destination_ip", ""))[:45],
            "protocol": str(data.get("protocol", "UNKNOWN"))[:10],
            "source_port": int(data.get("source_port", 0)),
            "destination_port": int(data.get("destination_port", 0)),
            "packet_size": int(data.get("packet_size", 64)),
            "flags": str(data.get("flags", ""))[:50],
            "payload_size": int(data.get("payload_size", 0)),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        src_ip = packet["source_ip"]
        fvec = extract_feature_vector(packet, src_ip)
        ml_result = ml_engine.predict_single(packet)

        if ml_result.get("label") in ["Suspicious", "Malicious"]:
            report = orchestrator.process_anomaly(packet, fvec, ml_result)
            return jsonify({
                "status": "ok",
                "label": ml_result.get("label"),
                "anomaly_score": ml_result.get("anomaly_score"),
                "incident_id": report.get("incident_id") if report else None,
                "risk_score": report.get("risk_score") if report else 0,
                "attack_type": ml_result.get("attack_type")
            })
        else:
            return jsonify({
                "status": "ok",
                "label": "Normal",
                "anomaly_score": ml_result.get("anomaly_score"),
                "incident_id": None
            })

    except ValueError as e:
        return jsonify({"error": f"Invalid data: {e}"}), 400
    except Exception as e:
        logger.error(f"Analyze API error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/risk_breakdown", methods=["POST"])
@api_auth_required
def api_risk_breakdown():
    """Get detailed risk score breakdown."""
    try:
        data = request.get_json()
        breakdown = get_risk_breakdown(
            anomaly_score=float(data.get("anomaly_score", 0.5)),
            attack_type=str(data.get("attack_type", "Unknown_Anomaly")),
            traffic_intensity=float(data.get("traffic_intensity", 100))
        )
        return jsonify({"status": "ok", "breakdown": breakdown})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/system/control", methods=["POST"])
@api_auth_required
def api_system_control():
    """Start/stop synthetic traffic generator."""
    try:
        data = request.get_json()
        action = data.get("action", "")
        if action == "start_traffic":
            synthetic_generator.start(rate=0.05)
            return jsonify({"status": "ok", "message": "Traffic generator started"})
        elif action == "stop_traffic":
            synthetic_generator.stop()
            return jsonify({"status": "ok", "message": "Traffic generator stopped"})
        else:
            return jsonify({"error": "Unknown action"}), 400
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


# ─────────────────────────────────────────────────────────────────────
# PDF REPORT ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/report/<incident_id>/pdf")
@login_required
def download_pdf_report(incident_id: str):
    """Generate and download PDF incident report."""
    try:
        incident_id = str(incident_id)[:50]
        incident = get_incident_by_id(incident_id)

        if not incident:
            abort(404)

        pdf_path = generate_incident_pdf(incident)
        if not pdf_path or not os.path.exists(pdf_path):
            abort(500)

        return send_file(
            pdf_path,
            as_attachment=True,
            download_name=f"incident_report_{incident_id}.pdf",
            mimetype="application/pdf"
        )
    except Exception as e:
        logger.error(f"PDF generation error for {incident_id}: {e}")
        abort(500)


# ─────────────────────────────────────────────────────────────────────
# ERROR HANDLERS
# ─────────────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found"), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", code=500, message="Internal server error"), 500


@app.errorhandler(401)
def unauthorized(e):
    return jsonify({"error": "Unauthorized"}), 401


# ─────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    start_system()
    port = int(os.getenv("PORT", 8000))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    logger.info(f"Starting Network Threat AI System on port {port}")
    app.run(
        host="0.0.0.0",
        port=port,
        debug=True,
        use_reloader=False  # Disable reloader to prevent duplicate threads
    )
