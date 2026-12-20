# Python License Server Starter

A starter API for online license activation, device limits, expiry, revocation, and Ed25519-signed activation responses.

## Important
This is a development starter, not a production-ready licensing product. Free hosting can sleep or pause, so first activations may be slow or temporarily unavailable. Do not rely on it for paid customers until backups, monitoring, rate limits, abuse protection, and operational recovery are added.

## 1. Generate signing keys
Run locally:
```bash
python -c "import base64; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives import serialization; k=Ed25519PrivateKey.generate(); print('PRIVATE_B64='+base64.b64encode(k.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())).decode()); print('PUBLIC_B64='+base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode())"
```
Keep `PRIVATE_B64` only in the server's secret environment variable. Embed only the public key in the desktop client.

## 2. Local run
Set environment variables `DATABASE_URL`, `ADMIN_TOKEN`, and `ED25519_PRIVATE_KEY_B64`, then:
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```
For local testing only, PostgreSQL is required. Do not put secrets in source control.

## 3. API
- `GET /health`
- `POST /v1/activate` JSON: `{"license_key":"...","device_id":"..."}`
- `POST /v1/validate` same request
- `POST /admin/licenses` header `X-Admin-Token`, JSON: `{"label":"Customer","days":30,"max_devices":1}`
- `GET /admin/licenses` header `X-Admin-Token`
- `POST /admin/licenses/{id}/revoke` header `X-Admin-Token`

Open `/docs` on the deployed API for interactive API documentation.

## 4. Free hosting layout
Suggested test setup: Render Free Web Service + Neon Free PostgreSQL. Render Free services sleep after 15 minutes idle and may take about a minute to wake. Neon Free compute scales to zero after inactivity. Neon Free currently lists 1 GB storage and 100 CU-hours per project/month; confirm current limits before deployment.

## 5. Next steps
1. Create a Neon PostgreSQL project and copy its connection string.
2. Push this folder to a private GitHub repository.
3. Create a Render Web Service from that repository.
4. Add the three environment variables in Render.
5. Deploy and test `/health`, then create and activate a test license.
6. Integrate the public-key signature verification into your Python desktop app.

The current API does not yet include a browser-based admin dashboard, rate limiting, license transfer workflow, audit log, or client-side signature verification. Add these before commercial launch.
