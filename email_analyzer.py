import hashlib
import re
from email import policy
from email.parser import BytesParser
import dns.resolver
from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# Allow your Vite dev server / Express backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Common brands targeted in phishing (extend as needed)
BRAND_DOMAINS = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "outlook.com"],
    "amazon": ["amazon.com", "amazon.in"],
}

def check_dns_txt(domain: str, prefix: str = "") -> str:
    try:
        query = f"{prefix}{domain}" if prefix else domain
        answers = dns.resolver.resolve(query, "TXT", lifetime=3)
        for rdata in answers:
            txt = "".join(part.decode() if isinstance(part, bytes) else str(part) for part in rdata.strings)
            if txt.lower().startswith("v=spf1") or txt.lower().startswith("v=dmarc1"):
                return txt
    except Exception:
        pass
    return ""

def get_auth_status(auth_header: str, protocol: str) -> str:
    match = re.search(rf"{protocol}=(pass|fail|softfail|neutral|none|temperror|permerror)", auth_header, re.IGNORECASE)
    return match.group(1).upper() if match else "NOT FOUND"

@app.post("/api/analyze-email")
async def analyze_email(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml files are supported.")

    raw_bytes = await file.read()
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    from_header = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "")
    auth_results = " ".join(msg.get_all("Authentication-Results", []))

    # 1. Extract display name & actual email address
    display_name, actual_email = "", from_header.strip()
    m = re.match(r'"?([^"<]*)"?\s*<([^>]+)>', from_header)
    if m:
        display_name, actual_email = m.group(1).strip(), m.group(2).strip()

    sender_domain = actual_email.split("@")[-1].lower().strip(">") if "@" in actual_email else ""

    # 2. Brand / Display-name spoofing check
    spoofing_flags = []
    if display_name and sender_domain:
        dn_lower = display_name.lower()
        for brand, official_domains in BRAND_DOMAINS.items():
            if brand in dn_lower and not any(sender_domain == d or sender_domain.endswith("." + d) for d in official_domains):
                spoofing_flags.append(f"Display name mentions '{brand.upper()}', but sender domain is '{sender_domain}'.")

    # 3. Reply-To mismatch check
    reply_to_mismatch = False
    if reply_to and actual_email:
        if actual_email.lower() not in reply_to.lower():
            reply_to_mismatch = True
            spoofing_flags.append(f"Reply-To ({reply_to}) differs from From address ({actual_email}).")

    # 4. SPF, DKIM, DMARC from headers + live DNS policy lookup
    spf_status = get_auth_status(auth_results, "spf")
    dkim_status = get_auth_status(auth_results, "dkim")
    dmarc_status = get_auth_status(auth_results, "dmarc")

    spf_record = check_dns_txt(sender_domain) if sender_domain else ""
    dmarc_record = check_dns_txt(sender_domain, "_dmarc.") if sender_domain else ""

    # 5. Extract URLs from plain text & HTML body
    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_text += part.get_content() or ""
                except Exception:
                    pass
    else:
        try:
            body_text = msg.get_content() or ""
        except Exception:
            pass

    urls = sorted(set(re.findall(r"""https?://[^\s<>"')]+""", body_text)))

    # 6. Extract attachment metadata & SHA-256 hashes
    attachments = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True)
        if payload:
            attachments.append({
                "filename": part.get_filename() or "unnamed",
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "content_type": part.get_content_type(),
            })

    # 7. Calculate simple risk score (0–100)
    risk_score = 0
    if spf_status in ("FAIL", "SOFTFAIL"): risk_score += 25
    if dkim_status == "FAIL": risk_score += 25
    if dmarc_status == "FAIL": risk_score += 20
    if reply_to_mismatch: risk_score += 15
    if spoofing_flags: risk_score += 25
    risk_score = min(risk_score, 100)

    verdict = "SAFE"
    if risk_score >= 60:
        verdict = "PHISHING"
    elif risk_score >= 25:
        verdict = "SUSPICIOUS"

    return {
        "verdict": verdict,
        "risk_score": risk_score,
        "subject": subject,
        "from_display_name": display_name,
        "from_email": actual_email,
        "sender_domain": sender_domain,
        "reply_to": reply_to,
        "return_path": return_path,
        "reply_to_mismatch": reply_to_mismatch,
        "spoofing_flags": spoofing_flags,
        "auth": {
            "SPF": spf_status,
            "DKIM": dkim_status,
            "DMARC": dmarc_status,
            "spf_dns_record": spf_record or "None found",
            "dmarc_dns_record": dmarc_record or "None found",
        },
        "extracted_urls": urls,
        "attachments": attachments,
    }