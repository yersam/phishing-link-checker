import re
import ipaddress
from urllib.parse import urlparse
from datetime import datetime

import streamlit as st
import pandas as pd
import tldextract

st.set_page_config(page_title="Phishing Link Checker", layout="centered")

# ----------------- Styling (soft, not too strict) -----------------
st.markdown("""
<style>
.header {
  font-size: 28px;
  font-weight: 650;
  margin-bottom: 2px;
}
.subheader {
  color: rgba(255,255,255,0.75);
  margin-bottom: 18px;
}
.panel {
  padding: 16px;
  border-radius: 12px;
  border: 1px solid rgba(255,255,255,0.12);
  background: rgba(255,255,255,0.03);
}
.badge-low {display:inline-block; padding:4px 10px; border-radius:999px; background:rgba(63,185,80,0.18); color:#3fb950; font-weight:650;}
.badge-med {display:inline-block; padding:4px 10px; border-radius:999px; background:rgba(210,153,34,0.18); color:#d29922; font-weight:650;}
.badge-high{display:inline-block; padding:4px 10px; border-radius:999px; background:rgba(248,81,73,0.18); color:#f85149; font-weight:650;}
.small {color: rgba(255,255,255,0.70); font-size: 13px;}
</style>
""", unsafe_allow_html=True)

st.markdown('<div class="header">Phishing Link Checker</div>', unsafe_allow_html=True)
st.markdown('<div class="subheader">URL risk scoring based on common phishing indicators (heuristics).</div>', unsafe_allow_html=True)

# ----------------- Defaults -----------------
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "monster", "gq", "tk", "ml", "cf"}
SUSPICIOUS_WORDS = {"login", "verify", "secure", "update", "account", "bank", "payment", "confirm", "support", "invoice"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly"}

EXAMPLES = [
    "http://secure-login-bank-update.xyz/account/verify",
    "https://bit.ly/something",
    "https://example.com",
    "http://192.168.1.10/login",
    "https://accounts.google.com"
]

# ----------------- State -----------------
if "history" not in st.session_state:
    st.session_state.history = []

if "last_report" not in st.session_state:
    st.session_state.last_report = ""

# ----------------- Helpers -----------------
def normalize_url(u: str) -> str:
    u = (u or "").strip()
    if not u:
        return u
    if not re.match(r"^[a-zA-Z]+://", u):
        u = "https://" + u
    return u

def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def subdomain_count(subdomain: str) -> int:
    if not subdomain:
        return 0
    return len([x for x in subdomain.split(".") if x])

def analyze_url(url: str, settings: dict):
    reasons = []
    score = 0

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()

    ext = tldextract.extract(host)
    registered_domain = ".".join([p for p in [ext.domain, ext.suffix] if p]).lower()

    # Rule toggles
    check_https = settings["check_https"]
    check_at = settings["check_at"]
    check_ip = settings["check_ip"]
    check_len = settings["check_len"]
    check_hyphen = settings["check_hyphen"]
    check_subdomains = settings["check_subdomains"]
    check_tld = settings["check_tld"]
    check_shorteners = settings["check_shorteners"]
    check_words = settings["check_words"]

    # https
    if check_https and scheme != "https":
        score += 2
        reasons.append(("Missing HTTPS", "Uses scheme other than https", 2))

    # @
    if check_at and "@" in url:
        score += 3
        reasons.append(("Contains '@'", "Often used to hide the real domain", 3))

    # IP
    if check_ip and host and is_ip(host):
        score += 4
        reasons.append(("IP instead of domain", "Direct IP URLs are frequently suspicious", 4))

    # length
    if check_len and len(url) > settings["len_threshold"]:
        score += 2
        reasons.append(("Long URL", f"Length is > {settings['len_threshold']} characters", 2))

    # hyphens
    if check_hyphen and host.count("-") >= settings["hyphen_threshold"]:
        score += 2
        reasons.append(("Many hyphens", f"Hyphens in host >= {settings['hyphen_threshold']}", 2))

    # subdomains
    if check_subdomains:
        sc = subdomain_count(ext.subdomain)
        if sc >= settings["subdomain_threshold"]:
            score += 2
            reasons.append(("Many subdomains", f"Subdomains count >= {settings['subdomain_threshold']}", 2))

    # tld
    if check_tld and ext.suffix in SUSPICIOUS_TLDS:
        score += 2
        reasons.append(("Suspicious TLD", f".{ext.suffix} is often abused", 2))

    # shorteners
    if check_shorteners and host in SHORTENERS:
        score += 2
        reasons.append(("URL shortener", "Shorteners can hide the real destination", 2))

    # suspicious words
    if check_words:
        text = f"{host} {path} {query}"
        hits = sorted({w for w in SUSPICIOUS_WORDS if w in text})
        if hits:
            score += 2
            reasons.append(("Suspicious keywords", ", ".join(hits), 2))

    # Risk mapping
    if score <= settings["low_max"]:
        risk = "LOW"
        confidence = 30
    elif score <= settings["med_max"]:
        risk = "MEDIUM"
        confidence = 65
    else:
        risk = "HIGH"
        confidence = 90

    result = {
        "risk": risk,
        "score": score,
        "confidence": confidence,
        "scheme": scheme,
        "host": host,
        "registered_domain": registered_domain,
        "reasons": reasons
    }
    return result

def build_report(url: str, result: dict) -> str:
    lines = []
    lines.append("=== Phishing Link Checker Report ===\n")
    lines.append(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    lines.append(f"URL: {url}\n")
    lines.append(f"Host: {result['host']}\n")
    lines.append(f"Registered domain: {result['registered_domain']}\n")
    lines.append(f"Scheme: {result['scheme']}\n")
    lines.append(f"Risk: {result['risk']}\n")
    lines.append(f"Score: {result['score']}\n")
    lines.append(f"Confidence: {result['confidence']}%\n\n")

    lines.append("--- Indicators ---\n")
    if not result["reasons"]:
        lines.append("No suspicious indicators detected.\n")
    else:
        for i, (name, detail, pts) in enumerate(result["reasons"], 1):
            lines.append(f"{i}. {name} (+{pts}) — {detail}\n")

    return "".join(lines)

# ----------------- Layout -----------------
tab1, tab2, tab3 = st.tabs(["Analyzer", "History", "About"])

with tab1:
    # Settings panel
    with st.expander("Settings", expanded=False):
        st.markdown('<div class="panel">', unsafe_allow_html=True)

        colS1, colS2, colS3 = st.columns(3)
        with colS1:
            len_threshold = st.number_input("Long URL threshold", min_value=40, max_value=200, value=80, step=5)
            hyphen_threshold = st.number_input("Hyphen threshold", min_value=1, max_value=10, value=3, step=1)
        with colS2:
            subdomain_threshold = st.number_input("Subdomain threshold", min_value=1, max_value=10, value=3, step=1)
            low_max = st.number_input("LOW max score", min_value=0, max_value=10, value=2, step=1)
        with colS3:
            med_max = st.number_input("MEDIUM max score", min_value=1, max_value=20, value=6, step=1)

        st.write("Enable rules:")
        r1, r2, r3 = st.columns(3)
        with r1:
            check_https = st.checkbox("HTTPS check", value=True)
            check_at = st.checkbox("@ symbol check", value=True)
            check_ip = st.checkbox("IP host check", value=True)
        with r2:
            check_len = st.checkbox("Long URL check", value=True)
            check_hyphen = st.checkbox("Hyphens check", value=True)
            check_subdomains = st.checkbox("Subdomains check", value=True)
        with r3:
            check_tld = st.checkbox("TLD check", value=True)
            check_shorteners = st.checkbox("Shortener check", value=True)
            check_words = st.checkbox("Keyword check", value=True)

        st.markdown('</div>', unsafe_allow_html=True)

    settings = {
        "len_threshold": int(len_threshold),
        "hyphen_threshold": int(hyphen_threshold),
        "subdomain_threshold": int(subdomain_threshold),
        "low_max": int(low_max),
        "med_max": int(med_max),
        "check_https": check_https,
        "check_at": check_at,
        "check_ip": check_ip,
        "check_len": check_len,
        "check_hyphen": check_hyphen,
        "check_subdomains": check_subdomains,
        "check_tld": check_tld,
        "check_shorteners": check_shorteners,
        "check_words": check_words,
    }

    # Input + buttons
    cA, cB = st.columns([3, 1])
    with cA:
        url_input = st.text_input("URL", placeholder="Paste a URL here")
    with cB:
        chosen = st.selectbox("Example", ["(none)"] + EXAMPLES)

    if chosen != "(none)" and not url_input:
        url_input = chosen

    b1, b2, b3, b4 = st.columns(4)
    analyze_btn = b1.button("Analyze", use_container_width=True)
    example_btn = b2.button("Load example", use_container_width=True)
    clear_btn = b3.button("Clear history", use_container_width=True)
    copy_btn = b4.button("Copy report", use_container_width=True)

    if example_btn:
        # Load the first example into the input by storing in session state
        # Streamlit doesn't let us programmatically set text_input directly, so we show a hint instead.
        st.info("Select an example from the dropdown on the right, then press Analyze.")

    if clear_btn:
        st.session_state.history = []
        st.session_state.last_report = ""
        st.success("History cleared.")

    if analyze_btn:
        if not (url_input or "").strip():
            st.error("Please paste a URL first.")
        else:
            url = normalize_url(url_input)

            with st.spinner("Analyzing indicators..."):
                st.progress(60)

            result = analyze_url(url, settings)
            report = build_report(url, result)
            st.session_state.last_report = report

            # Result panel
            st.markdown('<div class="panel">', unsafe_allow_html=True)

            if result["risk"] == "LOW":
                st.markdown(f'<span class="badge-low">Risk: LOW</span>', unsafe_allow_html=True)
            elif result["risk"] == "MEDIUM":
                st.markdown(f'<span class="badge-med">Risk: MEDIUM</span>', unsafe_allow_html=True)
            else:
                st.markdown(f'<span class="badge-high">Risk: HIGH</span>', unsafe_allow_html=True)

            st.write("")
            st.progress(result["confidence"])
            st.write(f"Score: {result['score']} | Confidence: {result['confidence']}%")
            st.write(f"Host: {result['host']}")
            st.write(f"Registered domain: {result['registered_domain']}")

            st.write("Indicators")
            if not result["reasons"]:
                st.write("No suspicious indicators detected.")
                reasons_df = pd.DataFrame(columns=["Indicator", "Details", "Points"])
            else:
                reasons_df = pd.DataFrame(
                    [{"Indicator": n, "Details": d, "Points": p} for (n, d, p) in result["reasons"]]
                )
                st.dataframe(reasons_df, use_container_width=True)

            st.download_button(
                "Download report (TXT)",
                data=report.encode("utf-8"),
                file_name="report.txt",
                mime="text/plain",
                use_container_width=True
            )

            st.markdown('</div>', unsafe_allow_html=True)

            # Save history
            st.session_state.history.append({
                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "url": url,
                "risk": result["risk"],
                "score": result["score"],
                "confidence": result["confidence"],
                "domain": result["registered_domain"],
                "host": result["host"]
            })

    if copy_btn:
        if st.session_state.last_report:
            st.code(st.session_state.last_report)
            st.info("Copy the report from the box above (Ctrl+C).")
        else:
            st.warning("No report yet. Run Analyze first.")

with tab2:
    st.subheader("History")
    if not st.session_state.history:
        st.info("No items yet. Run an analysis first.")
    else:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df, use_container_width=True)

        c1, c2, c3 = st.columns(3)
        c1.metric("Total scans", int(len(df)))
        c2.metric("High risk", int((df["risk"] == "HIGH").sum()))
        c3.metric("Unique domains", int(df["domain"].nunique()))

        st.write("Risk distribution")
        st.bar_chart(df["risk"].value_counts())

        csv = df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "Download history (CSV)",
            data=csv,
            file_name="history.csv",
            mime="text/csv"
        )

with tab3:
    st.subheader("About")
    st.write(
        "This is an educational project that evaluates a URL using heuristic indicators commonly seen in phishing."
    )
    st.write("Indicators include HTTPS absence, '@' usage, IP-based hosts, excessive length, many hyphens/subdomains, suspicious TLDs, URL shorteners, and phishing keywords.")
    st.write("Output is a risk level (LOW/MEDIUM/HIGH) with a downloadable report and a local history dashboard.")