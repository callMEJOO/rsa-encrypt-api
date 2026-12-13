import base64
from urllib.parse import quote
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

app = FastAPI()

PUBLIC_KEY_B64 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAphrCknQM/pUZFn80mMEE"
    "XgjCu4Mx7K1bUpF0/elxbYl7SaUyX3vvJ+plzBLA6vi/WWT4qdT3Q12RyipqVdLc"
    "N+oHXQo7DSMw0LFUNuLKFAvfvvMoM3BYKRFL2sYSRqk8zDayOCAxz6bhNeVxplS6"
    "AcvmX9aRcO1DYGQCR2UzoCBJ1ojClvU3/P38c1RbcC6cpd6GLDjaItKhxt2/SVQ6"
    "eymtlrhgNPZAO9mesk59F5qgcBTcRseVlPe7149IFYmyadY5gh8XOrA43e/77HBU"
    "IRza8it+4wPBCqZEoi+qh7fAk2sbIsGgZXh6IzdxTOdrt15/W32Iy6OmNaLIiOEb"
    "RwIDAQAB"
)

pem = (
    "-----BEGIN PUBLIC KEY-----\n"
    + "\n".join(PUBLIC_KEY_B64[i : i + 64] for i in range(0, len(PUBLIC_KEY_B64), 64))
    + "\n-----END PUBLIC KEY-----"
).encode("utf-8")

PUBLIC_KEY = serialization.load_pem_public_key(pem)


class EncryptRequest(BaseModel):
    credentials: str
    include_extra_params: bool = True
    provider: str = "DbxUserLogin"


def encrypt_value(text: str) -> str:
    cipher = PUBLIC_KEY.encrypt(text.encode("utf-8"), padding.PKCS1v15())
    return quote(base64.b64encode(cipher).decode("utf-8"), safe="")


@app.get("/")
def health():
    return {"status": "ok"}


@app.post("/encrypt")
def encrypt(req: EncryptRequest):
    if ":" not in req.credentials:
        raise HTTPException(status_code=400, detail="Format must be user:pass")
    user, pwd = req.credentials.split(":", 1)
    enc_user = encrypt_value(user)
    enc_pass = encrypt_value(pwd)
    form_body = f"UserName={enc_user}&Password={enc_pass}"
    if req.include_extra_params:
        form_body += f"&rememberMe=true&publicKeyVersion=1.0&provider={req.provider}"
    return {"UserName": enc_user, "Password": enc_pass, "form_body": form_body}