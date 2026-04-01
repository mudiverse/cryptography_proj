# Build Secure IP Sharing System with Streamlit + ngrok

## Goal

Build a full working system that:

* Embeds ownership data into images using LSB steganography
* Signs images using RSA
* Generates QR codes with a real URL (ngrok/public URL)
* Allows receiver to scan QR → open link → authenticate → download file
* Allows authority to extract watermark from any image
* Shows visual difference between original and watermarked images

---

## Tech Stack

* Python 3.10+
* Streamlit
* Pillow
* numpy
* rsa
* hashlib
* qrcode
* pyzbar (QR scan)
* pyngrok (for ngrok tunnel)

---

## Project Structure

secure-ip-system/
│
├── app.py
├── lsb.py
├── rsa_utils.py
├── qr_utils.py
├── verify.py
├── diff_utils.py
├── server_storage/
├── keys/
│   ├── public.pem
│   ├── private.pem

---

## MODULE 1: LSB (lsb.py)

Functions:

embed_data(image, message) -> watermarked_image

* Convert message to binary
* Replace LSB of RGB channels
* Return modified image

extract_data(image) -> string

* Read LSB bits
* Convert to text
* Stop at delimiter "###END###"

---

## MODULE 2: RSA (rsa_utils.py)

load_keys()

sign_file(image_bytes)

* SHA-256 hash
* Sign using private key

verify_file(image_bytes, signature)

* Hash again
* Compare with decrypted signature

---

## MODULE 3: QR (qr_utils.py)

generate_qr(url) -> image

scan_qr(image) -> url

---

## MODULE 4: DIFF VISUALIZATION (diff_utils.py)

create_diff_image(original, watermarked)

* Compare pixel-by-pixel
* Highlight changed pixels in RED
* Return diff image

---

## MODULE 5: VERIFY (verify.py)

validate_receiver(input_id, qr_id)

check_expiry(timestamp)

---

## STREAMLIT APP (app.py)

Use tabs:

[ Sender ] [ Receiver ] [ Authority ]

---

# TAB 1: SENDER

## Inputs:

* Upload image
* Owner ID
* License ID
* Receiver ID

## Steps:

1. Embed watermark
   message format:
   owner|license|timestamp###END###

2. Show:

* Original image
* Watermarked image

3. Show visual diff:

* Use diff_utils

4. Sign file:

* Generate RSA signature
* Save .sig file

5. Save to server_storage:
   file_id = random string

6. Start ngrok tunnel using pyngrok:
   public_url = ngrok.connect(8501)

7. Generate access URL:
   public_url + "?file_id=...&receiver=..."

8. Generate QR code

## Display:

* QR code
* URL

---

# TAB 2: RECEIVER

## Inputs:

* Upload QR OR auto-detect query params
* Enter receiver ID

## Logic:

1. If URL params exist:

* Read file_id, receiver

2. Validate receiver

3. Load file from server_storage

4. Verify signature

5. Extract watermark

6. Show:

* Access granted/denied
* Owner info
* Image preview

7. Provide download button

---

# TAB 3: AUTHORITY

## Inputs:

* Upload any image
* Optional: upload signature

## Steps:

1. Extract watermark

2. Parse:
   owner|license|timestamp

3. Show extracted data

4. If signature provided:

* verify RSA

## Output:

* Ownership confirmed
* Tampering status

---

## UI REQUIREMENTS

* Use columns for side-by-side images
* Clear headings
* Use success/error messages
* Show diff image clearly
* Clean layout

---

## IMPORTANT FEATURES

* LSB watermark embedding + extraction
* RSA signing + verification
* QR with real URL (ngrok)
* URL-based routing
* Authority forensic check
* Visual pixel difference

---

## NGROK INTEGRATION

Use pyngrok:

from pyngrok import ngrok

public_url = ngrok.connect(8501)

Display this URL and use in QR

---

## OUTPUT

Final system should allow:

1. Sender creates secured image
2. QR generated with public link
3. Receiver scans QR on phone
4. Opens app in browser
5. Authenticates
6. Downloads file
7. Authority can verify ownership anytime

---

## BONUS

* Highlight changed pixels
* Show binary bits preview

---

## END GOAL

A fully working Streamlit app demonstrating:

* Secure sharing
* Controlled access
* Anti-piracy ownership tracking

---

Generate full working code for all modules and app.py.
