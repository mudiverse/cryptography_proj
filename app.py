"""
Streamlit UI: Sender | Receiver | Authority — LSB, RSA, QR URL (ngrok), diff view.
"""

from __future__ import annotations

import time
import uuid
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import streamlit as st
from PIL import Image

from diff_utils import create_diff_image
from lsb import embed_data, extract_data, message_bits_preview
from qr_utils import generate_qr, scan_qr
from rsa_utils import sha256_hex, sign_file, verify_file
from verify import check_expiry, parse_watermark_pipe, validate_receiver

st.set_page_config(page_title="Secure IP Sharing", layout="wide")

APP_ROOT = Path(__file__).resolve().parent
STORAGE = APP_ROOT / "server_storage"
STORAGE.mkdir(parents=True, exist_ok=True)

SK_FILE_ID = "file_id"
SK_WATERMARKED = "watermarked_path"
SK_RAW_UPLOAD = "raw_upload_path"
SK_SIGNATURE = "signature_bytes"
SK_SIG_PATH = "sig_path"
SK_EMBEDDED_MSG = "embedded_msg_plain"
SK_NGROK_URL = "ngrok_public_url"
SK_NGROK_TUNNEL = "ngrok_tunnel_obj"


def _init_session() -> None:
    defaults = (
        (SK_FILE_ID, None),
        (SK_WATERMARKED, None),
        (SK_RAW_UPLOAD, None),
        (SK_SIGNATURE, None),
        (SK_SIG_PATH, None),
        (SK_EMBEDDED_MSG, None),
        (SK_NGROK_URL, None),
        (SK_NGROK_TUNNEL, None),
    )
    for k, v in defaults:
        if k not in st.session_state:
            st.session_state[k] = v


_init_session()


def _qp_val(qp: object, key: str) -> str | None:
    """Normalize Streamlit query param values (str or list)."""
    if not hasattr(qp, "get"):
        return None
    v = qp.get(key)
    if v is None:
        return None
    if isinstance(v, (list, tuple)):
        return str(v[0]) if v else None
    return str(v)


st.title("Secure IP Sharing System")
st.caption("LSB watermark · RSA integrity · QR with access URL (ngrok)")

tabs = st.tabs(["Sender", "Receiver", "Authority"])


def _parse_access_url(url: str) -> dict[str, str | None]:
    u = urlparse(url.strip())
    qs = parse_qs(u.query)
    return {
        "file_id": (qs.get("file_id") or [None])[0],
        "receiver": (qs.get("receiver") or [None])[0],
        "expiry": (qs.get("expiry") or [None])[0],
    }


def _disconnect_ngrok() -> None:
    tunnel = st.session_state.get(SK_NGROK_TUNNEL)
    if tunnel is None:
        return
    try:
        from pyngrok import ngrok

        ngrok.disconnect(tunnel.public_url)
    except Exception:
        pass
    st.session_state[SK_NGROK_TUNNEL] = None
    st.session_state[SK_NGROK_URL] = None


# --- TAB 1: SENDER ---
with tabs[0]:
    st.header("Sender")
    st.markdown("Embed `owner|license|timestamp`, sign RSA, expose access URL via ngrok, QR encodes that URL.")

    col_u, col_a = st.columns(2)
    with col_u:
        up = st.file_uploader(
            "Upload image (PNG recommended; lossless)",
            type=["png", "jpg", "jpeg", "bmp"],
        )
        owner_id = st.text_input("Owner ID", key="s_owner")
        license_id = st.text_input("License ID", key="s_lic")
        receiver_id = st.text_input("Receiver ID (embedded in access URL)", key="s_recv")
        expiry_hours = st.number_input(
            "Access valid for (hours from now)",
            min_value=0.1,
            max_value=8760.0,
            value=24.0,
            key="s_exp_h",
        )

    with col_a:
        if st.button("Embed watermark", type="primary"):
            if not up:
                st.error("Upload an image first.")
            elif not owner_id.strip() or not license_id.strip() or not receiver_id.strip():
                st.error("Owner ID, License ID, and Receiver ID are required.")
            else:
                try:
                    fid = uuid.uuid4().hex
                    raw_path = STORAGE / f"{fid}_upload.png"
                    wm_path = STORAGE / f"{fid}.png"

                    pil_in = Image.open(BytesIO(up.getvalue()))
                    raw_path.write_bytes(up.getvalue())

                    ts = time.time()
                    plain = f"{owner_id.strip()}|{license_id.strip()}|{ts}"
                    wm_img = embed_data(pil_in, plain)
                    wm_img.save(wm_path)

                    st.session_state[SK_FILE_ID] = fid
                    st.session_state[SK_WATERMARKED] = str(wm_path)
                    st.session_state[SK_RAW_UPLOAD] = str(raw_path)
                    st.session_state[SK_SIGNATURE] = None
                    st.session_state[SK_SIG_PATH] = None
                    st.session_state[SK_EMBEDDED_MSG] = plain

                    st.success(f"Watermarked file saved. **file_id**: `{fid}`")
                except Exception as e:
                    st.error(f"Embed failed: {e}")

    if st.session_state[SK_RAW_UPLOAD] and st.session_state[SK_WATERMARKED]:
        st.subheader("Original · watermarked · diff")
        c1, c2, c3 = st.columns(3)
        with c1:
            st.image(st.session_state[SK_RAW_UPLOAD], caption="Original", use_container_width=True)
        with c2:
            st.image(st.session_state[SK_WATERMARKED], caption="Watermarked", use_container_width=True)
        with c3:
            try:
                dimg = create_diff_image(
                    st.session_state[SK_RAW_UPLOAD],
                    st.session_state[SK_WATERMARKED],
                )
                st.image(dimg, caption="Changed pixels (red)", use_container_width=True)
            except Exception as ex:
                st.caption(f"Diff failed: {ex}")

        if st.session_state.get(SK_EMBEDDED_MSG):
            st.text_area(
                "Binary bits preview (truncated)",
                value=message_bits_preview(st.session_state[SK_EMBEDDED_MSG], max_bits=128),
                height=100,
            )

    st.divider()
    st.subheader("Sign + ngrok + QR")

    if not st.session_state[SK_WATERMARKED]:
        st.info("Embed a watermark first.")
    else:
        st.write(f"**file_id:** `{st.session_state[SK_FILE_ID]}`")

        if st.button("Sign watermarked file (RSA-SHA256)"):
            try:
                wm_path = Path(st.session_state[SK_WATERMARKED])
                b = wm_path.read_bytes()
                sig = sign_file(b)
                sig_path = STORAGE / f"{st.session_state[SK_FILE_ID]}.sig"
                sig_path.write_bytes(sig)
                st.session_state[SK_SIGNATURE] = sig
                st.session_state[SK_SIG_PATH] = str(sig_path)
                st.success("Signature saved to server_storage.")
            except Exception as e:
                st.error(f"Signing failed: {e}")

        if st.session_state[SK_SIGNATURE]:
            b = Path(st.session_state[SK_WATERMARKED]).read_bytes()
            st.metric("SHA-256 (watermarked bytes)", sha256_hex(b)[:32] + "…")
            hx = st.session_state[SK_SIGNATURE].hex()
            st.text_area("Signature preview (hex)", value=hx[:128] + ("…" if len(hx) > 128 else ""), height=72)

        cng1, cng2 = st.columns(2)
        with cng1:
            if st.button("Start ngrok tunnel (port 8501)"):
                try:
                    from pyngrok import ngrok
                except ImportError:
                    st.error("Install pyngrok: `python -m pip install pyngrok`")
                else:
                    try:
                        _disconnect_ngrok()
                        tunnel = ngrok.connect(8501)
                        st.session_state[SK_NGROK_TUNNEL] = tunnel
                        st.session_state[SK_NGROK_URL] = tunnel.public_url
                        st.success(f"Tunnel: `{tunnel.public_url}`")
                    except Exception as e:
                        st.error(f"ngrok failed: {e}. Set NGROK_AUTHTOKEN if required.")
        with cng2:
            if st.button("Stop ngrok"):
                _disconnect_ngrok()
                st.success("ngrok stopped (if it was running).")

        base_url = st.session_state.get(SK_NGROK_URL) or "http://localhost:8501"
        st.text_input("Base URL for QR (ngrok or localhost)", value=base_url, key="display_base", disabled=True)

        expiry_ts = time.time() + float(expiry_hours) * 3600.0
        params = {
            "file_id": st.session_state[SK_FILE_ID],
            "receiver": receiver_id.strip() if receiver_id else "",
            "expiry": str(expiry_ts),
        }
        access_url = f"{str(base_url).rstrip('/')}/?{urlencode(params)}"
        st.text_area("Access URL", value=access_url, height=88)

        if st.button("Generate QR for access URL"):
            try:
                qr_img = generate_qr(access_url)
                qpath = STORAGE / f"{st.session_state[SK_FILE_ID]}_qr.png"
                qr_img.save(qpath)
                st.success("QR generated.")
                st.image(qr_img, caption="Scan to open app with query params", width=320)
            except Exception as e:
                st.error(f"QR failed: {e}")


# --- TAB 2: RECEIVER ---
with tabs[1]:
    st.header("Receiver")
    st.markdown("Open the app from the QR link **or** upload a screenshot of the QR. Then enter your receiver ID.")

    qp = st.query_params
    link_fid = _qp_val(qp, "file_id")
    link_recv = _qp_val(qp, "receiver")
    link_exp = _qp_val(qp, "expiry")

    if link_fid or link_recv or link_exp:
        st.info("URL query parameters detected (opened from link).")
        colq1, colq2, colq3 = st.columns(3)
        with colq1:
            st.text_input("file_id (from URL)", value=str(link_fid or ""), disabled=True, key="r_fid_url")
        with colq2:
            st.text_input("receiver (from URL)", value=str(link_recv or ""), disabled=True, key="r_recv_url")
        with colq3:
            st.text_input("expiry (from URL)", value=str(link_exp or ""), disabled=True, key="r_exp_url")

    r1, r2 = st.columns(2)
    with r1:
        qr_upload = st.file_uploader("Optional: upload QR image", type=["png", "jpg", "jpeg"], key="recv_qr")
    with r2:
        recv_typed = st.text_input("Your receiver ID (must match URL)", key="recv_id_in")

    if st.button("Verify & access", type="primary", key="recv_go"):
        fid = None
        recv_param = None
        exp_param = None

        if qr_upload:
            tmp = STORAGE / "_recv_scan_qr.png"
            tmp.write_bytes(qr_upload.getvalue())
            try:
                url = scan_qr(str(tmp))
                parsed = _parse_access_url(url)
                fid = parsed["file_id"]
                recv_param = parsed["receiver"]
                exp_param = parsed["expiry"]
            except Exception as e:
                st.error(f"QR decode failed: {e}")
                fid = None
        elif link_fid:
            fid = str(link_fid)
            recv_param = str(link_recv) if link_recv else None
            exp_param = str(link_exp) if link_exp else None

        if not fid:
            st.error("No file_id: open this app from the QR link or upload a QR image.")
        elif not recv_typed.strip():
            st.error("Enter your receiver ID.")
        elif not recv_param:
            st.error("Missing receiver in link/QR.")
        elif not exp_param:
            st.error("Missing expiry in link/QR.")
        elif not check_expiry(exp_param):
            st.error("Access denied: link expired.")
        elif not validate_receiver(recv_typed.strip(), recv_param):
            st.error("Access denied: receiver ID does not match.")
        else:
            img_path = STORAGE / f"{fid}.png"
            sig_path = STORAGE / f"{fid}.sig"
            if not img_path.is_file():
                st.error("Secured image not found on this server.")
            elif not sig_path.is_file():
                st.error("Signature file missing.")
            else:
                data = img_path.read_bytes()
                sig = sig_path.read_bytes()
                if not verify_file(data, sig):
                    st.error("Access denied: RSA verification failed (tampering).")
                else:
                    st.success("Access granted. Integrity verified.")
                    try:
                        raw = extract_data(str(img_path))
                        meta = parse_watermark_pipe(raw)
                    except Exception as ex:
                        st.warning(f"Watermark extract/parse failed: {ex}")
                        meta = None
                    if meta:
                        st.write("**Ownership**")
                        st.json(meta)
                    st.image(str(img_path), caption="Watermarked image", use_container_width=True)
                    st.download_button(
                        "Download PNG",
                        data=data,
                        file_name=f"{fid}.png",
                        mime="image/png",
                        key=f"dl_{fid}",
                    )


# --- TAB 3: AUTHORITY ---
with tabs[2]:
    st.header("Authority")
    st.caption("Forensic: extract pipe-format watermark; optional RSA check.")

    a1, a2 = st.columns(2)
    with a1:
        auth_img = st.file_uploader("Upload any image", type=["png", "jpg", "jpeg", "bmp"], key="auth_img")
    with a2:
        auth_sig = st.file_uploader("Optional: .sig file", type=["sig"], key="auth_sig")

    if st.button("Extract & verify", type="primary", disabled=not auth_img):
        tmp = STORAGE / f"_auth_{uuid.uuid4().hex}.png"
        tmp.write_bytes(auth_img.getvalue())
        st.subheader("Watermark")
        try:
            raw = extract_data(str(tmp))
            meta = parse_watermark_pipe(raw)
        except Exception:
            meta = None
            st.error("Ownership not found / no valid watermark")
        else:
            if not meta:
                st.error("Could not parse owner|license|timestamp")
            else:
                st.success("Ownership confirmed")
                st.json(meta)

        st.subheader("RSA (optional)")
        if not auth_sig:
            st.info("No signature file — skipping integrity check.")
        else:
            img_bytes = tmp.read_bytes()
            ok = verify_file(img_bytes, auth_sig.getvalue())
            if ok:
                st.success("Signature valid — no tampering detected")
            else:
                st.error("Signature invalid — possible tampering")
