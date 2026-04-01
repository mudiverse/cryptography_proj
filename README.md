# Secure IP Sharing MVP

## Motive

Demonstrate **hidden ownership** (LSB watermark), **integrity** (RSA over image bytes), and **controlled access** via a **QR-encoded URL** (optionally through **ngrok** so a phone can open the same Streamlit app with query parameters).

## How it works

### Sender (`app.py` → Sender tab)

1. Upload an image and enter **Owner ID**, **License ID**, and **Receiver ID**.
2. The app embeds a text watermark: `owner|license|timestamp` and terminates the bitstream with `###END###` (see `lsb.py`).
3. **Diff view**: `diff_utils.create_diff_image()` highlights changed pixels in red.
4. **Sign**: RSA-SHA256 signature over the **watermarked PNG bytes** (`rsa_utils.sign_file(bytes)`).
5. **ngrok** (optional): `pyngrok` exposes `localhost:8501` as a public HTTPS URL.
6. **Access URL**: `base/?file_id=...&receiver=...&expiry=...` — encoded in a **QR** (`qr_utils.generate_qr(url)`).

### Receiver (Receiver tab)

- Open the app using the **QR link** (query params present), **or** upload a photo of the QR; the app decodes the **URL** and reads `file_id`, `receiver`, `expiry`.
- Enter your **receiver ID** and run **Verify & access**: checks expiry, receiver match, loads `server_storage/{file_id}.png` + `.sig`, verifies RSA, extracts watermark, shows **download**.

### Authority (Authority tab)

- Upload any image; `extract_data()` + `parse_watermark_pipe()` for `owner|license|timestamp`.
- Optional `.sig` upload: `verify_file(image_bytes, signature)`.

## Data formats

### Watermark (LSB)

- Plain text: `owner|license|timestamp` (timestamp is a float string in the pipe).
- On the wire: UTF-8 bytes of `(message + "###END###")` embedded in RGB LSBs.

### QR

- The QR contains a single **http(s) URL** with query parameters, not JSON.

## Main modules

| File | Role |
|------|------|
| `lsb.py` | `embed_data(image, message) -> PIL.Image`, `extract_data(image) -> str`, `message_bits_preview` |
| `rsa_utils.py` | `load_keys`, `sign_file(bytes)`, `verify_file(bytes, sig)`, `sha256_hex` |
| `qr_utils.py` | `generate_qr(url) -> PIL.Image`, `scan_qr(image) -> url` |
| `diff_utils.py` | `create_diff_image(original, watermarked)` (numpy + red highlight) |
| `verify.py` | `validate_receiver`, `check_expiry`, `parse_watermark_pipe` |
| `app.py` | Streamlit UI: **Sender \| Receiver \| Authority** |
| `generate_keys.py` | Writes `keys/public.pem` and `keys/private.pem` |

## Local storage

`server_storage/` holds `{file_id}.png`, `{file_id}.sig`, uploads, and QR PNGs.

## Run

```powershell
cd c:\Users\mudit\Desktop\secure-ip-system
python -m pip install -r requirements.txt
python generate_keys.py
python -m streamlit run app.py
```

Use **Sender → Start ngrok tunnel** once; configure [ngrok authtoken](https://ngrok.com/docs) if required (`NGROK_AUTHTOKEN` / `ngrok config`).

## Notes

- Prefer **PNG** end-to-end; JPEG compression destroys LSB data.
- **pyzbar** on Windows may need ZBar DLLs installed.
- QR encodes a **URL**; the phone must reach the **same machine** that hosts Streamlit and `server_storage/` (ngrok solves NAT).
