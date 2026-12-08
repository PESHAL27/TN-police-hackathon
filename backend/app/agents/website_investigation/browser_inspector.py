from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional
import uuid

from app.agents.website_investigation.safety_guard import (
    DANGEROUS_DOWNLOAD_EXTENSIONS,
    validate_url_safety,
)
from app.agents.website_investigation.url_normalizer import defang_text
from app.core.config import get_settings
from app.utils.masking import mask_email, mask_phone, mask_upi

PAYMENT_TEXT_PATTERNS = {
    "UPI": re.compile(r"\b(upi|bhim|gpay|phonepe|paytm|qr\s*code|vpa)\b", re.IGNORECASE),
    "Bank Transfer (IMPS/NEFT/RTGS)": re.compile(r"\b(imps|neft|rtgs|ifsc|account\s*number)\b", re.IGNORECASE),
    "Card / Net Banking": re.compile(r"\b(debit\s*card|credit\s*card|cvv|net\s*banking|card\s*number)\b", re.IGNORECASE),
    "Payment Gateway": re.compile(r"\b(razorpay|cashfree|payu|ccavenue|stripe|instamojo)\b", re.IGNORECASE),
    "Cryptocurrency / Wallet": re.compile(r"\b(usdt|bitcoin|btc|eth|crypto|wallet|binance)\b", re.IGNORECASE),
}

DOM_EXTRACTION_JS = """
() => {
  const title = document.title || '';
  const metaDescEl = document.querySelector('meta[name="description"], meta[property="og:description"]');
  const canonicalEl = document.querySelector('link[rel="canonical"]');
  const bodyText = document.body ? (document.body.innerText || '') : '';
  const forms = Array.from(document.querySelectorAll('form'));
  const pwInputs = document.querySelectorAll('input[type="password"]');
  const allInputs = Array.from(document.querySelectorAll('input'));
  const hasOtp = allInputs.some(el => {
    const attrs = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '')).toLowerCase();
    return attrs.includes('otp') || attrs.includes('pin');
  });
  const anchors = Array.from(document.querySelectorAll('a[href]')).slice(0, 30).map(a => a.href);
  return {
    title: title.slice(0, 500),
    metaDescription: metaDescEl ? (metaDescEl.getAttribute('content') || '').slice(0, 400) : '',
    canonicalHref: canonicalEl ? (canonicalEl.getAttribute('href') || '').slice(0, 500) : '',
    visibleText: bodyText.replace(/\\s+/g, ' ').trim().slice(0, 3500),
    formsCount: forms.length,
    hasPasswordField: pwInputs.length > 0,
    hasOtpField: hasOtp,
    inputCount: allInputs.length,
    links: anchors,
  };
}
"""


def _resolve_browser_executable() -> Optional[str]:
    settings = get_settings()
    if settings.playwright_executable_path and Path(settings.playwright_executable_path).exists():
        return settings.playwright_executable_path
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


def _extract_dom_payment_and_contacts(visible_text: str, links: List[str]) -> Dict[str, Any]:
    text = visible_text or ""
    payment_modes: List[Dict[str, Any]] = []
    for mode_name, pat in PAYMENT_TEXT_PATTERNS.items():
        if pat.search(text):
            payment_modes.append(
                {
                    "payment_mode": mode_name,
                    "source": "controlled_dom_text",
                    "verified": False,
                }
            )

    masked_contacts: List[str] = []
    for em in re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)[:5]:
        masked_contacts.append(mask_email(em))
    for ph in re.findall(r"(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b", text)[:5]:
        masked_contacts.append(mask_phone(ph))
    for upi in re.findall(r"\b[a-zA-Z0-9._-]{2,40}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|axl|ibl|paytm|upi)\b", text)[:5]:
        payment_modes.append(
            {
                "payment_mode": "UPI Handle (Public DOM)",
                "masked_value": mask_upi(upi),
                "source": "controlled_dom_text",
                "verified": False,
            }
        )

    defanged_links = [defang_text(lk) for lk in links[:15] if isinstance(lk, str)]
    return {
        "payment_modes": payment_modes,
        "masked_contacts": list(dict.fromkeys(masked_contacts)),
        "defanged_links": defanged_links,
    }


def _save_screenshot_bytes(png_bytes: bytes) -> Dict[str, Any]:
    settings = get_settings()
    evidence_dir = settings.screenshot_evidence_path
    evidence_code = f"EVD-W{uuid.uuid4().hex[:5].upper()}"
    filename = f"{evidence_code}.png"
    target_path = (evidence_dir / filename).resolve()
    # Guard against path escape
    target_path.relative_to(evidence_dir.resolve())
    target_path.write_bytes(png_bytes)
    sha256_hex = hashlib.sha256(png_bytes).hexdigest()
    return {
        "screenshot_captured": True,
        "screenshot_status": "captured",
        "evidence_code": evidence_code,
        "filename": filename,
        "storage_path": f"evidence_screenshots/{filename}",
        "sha256_hash": sha256_hex,
        "byte_size": len(png_bytes),
        "screenshot_url": f"/api/v1/agents/website-investigation/screenshots/{evidence_code}",
    }


def inspect_url_controlled(
    raw_url: str,
    canonical_domain: str,
    dns_resolver: Optional[Callable[[str, int], List[str]]] = None,
    playwright_factory: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Perform a strict, read-only headless Playwright inspection under SSRF, DNS-rebinding,
    timeout, request-count, page-size, download-blocking, and context-isolation controls.
    Never submits forms, enters credentials/OTPs/payments, or fabricates screenshots.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    inspection_code = f"WINS-{uuid.uuid4().hex[:8].upper()}"
    defanged_orig = defang_text(raw_url)
    defanged_dom = defang_text(canonical_domain)

    # Node 2 SSRF + DNS Rebinding Pre-check
    safety = validate_url_safety(raw_url, resolve_dns=True, dns_resolver=dns_resolver)
    if not safety.get("safe"):
        return {
            "inspection_code": inspection_code,
            "canonical_domain": canonical_domain,
            "defanged_domain": defanged_dom,
            "original_url_defanged": defanged_orig,
            "final_url_defanged": None,
            "inspection_status": "blocked_ssrf",
            "http_status_code": None,
            "page_title": None,
            "redirect_chain": [],
            "extracted_metadata": {},
            "dom_signals": {},
            "payment_modes": [],
            "screenshot_captured": False,
            "screenshot_status": "blocked_safety_check",
            "screenshot_evidence_code": None,
            "screenshot_sha256": None,
            "screenshot_url": None,
            "storage_path": None,
            "error_detail": safety.get("reason"),
            "inspected_at": now_iso,
        }

    target_url = safety["normalized_url"]
    initial_ips = set(safety.get("resolved_ips") or [])
    settings = get_settings()
    timeout_ms = max(2000, int(settings.website_inspection_timeout_seconds) * 1000)
    max_requests = max(5, int(settings.website_inspection_max_requests))
    max_bytes = max(65536, int(settings.website_inspection_max_bytes))

    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {
            "inspection_code": inspection_code,
            "canonical_domain": canonical_domain,
            "defanged_domain": defanged_dom,
            "original_url_defanged": defanged_orig,
            "final_url_defanged": None,
            "inspection_status": "unavailable",
            "http_status_code": None,
            "page_title": None,
            "redirect_chain": [],
            "extracted_metadata": {},
            "dom_signals": {},
            "payment_modes": [],
            "screenshot_captured": False,
            "screenshot_status": "unavailable",
            "screenshot_evidence_code": None,
            "screenshot_sha256": None,
            "screenshot_url": None,
            "storage_path": None,
            "error_detail": f"Playwright unavailable: {type(exc).__name__}",
            "inspected_at": now_iso,
        }

    redirect_chain: List[Dict[str, Any]] = []
    request_counter = {"count": 0}
    bytes_counter = {"count": 0}
    main_http_status: Optional[int] = None
    blocked_redirect_reason: Optional[str] = None

    pw_ctx_mgr = playwright_factory() if playwright_factory is not None else sync_playwright()
    try:
        with pw_ctx_mgr as pw:
            browser_args = [
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-background-networking",
                "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            ]
            # Keep Chromium's OS process sandbox enabled by default; only allow override in constrained Linux containers
            if os.getenv("CHROMIUM_NO_SANDBOX", "").lower() == "true":
                browser_args.append("--no-sandbox")

            # Pin initial validated public IP on real Chromium launch to prevent initial TOCTOU DNS rebinding
            init_host = safety.get("hostname") or ""
            sorted_ips = sorted(initial_ips)
            ipv4_candidates = [ip for ip in sorted_ips if ":" not in ip]
            pinned_ip = ipv4_candidates[0] if ipv4_candidates else (f"[{sorted_ips[0]}]" if sorted_ips else None)
            if (
                playwright_factory is None
                and pinned_ip
                and re.fullmatch(r"[a-z0-9.-]+", init_host)
            ):
                browser_args.append(f"--host-resolver-rules=MAP {init_host} {pinned_ip}")

            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "args": browser_args,
            }
            exe_path = _resolve_browser_executable()
            if exe_path and playwright_factory is None:
                launch_kwargs["executable_path"] = exe_path

            browser = pw.chromium.launch(**launch_kwargs)
            context = browser.new_context(
                accept_downloads=False,
                ignore_https_errors=False,
                service_workers="block",
                viewport={"width": 1280, "height": 800},
            )
            page = context.new_page()

            def _route_guard(route):
                nonlocal blocked_redirect_reason
                req = route.request
                req_url = req.url
                request_counter["count"] += 1
                if request_counter["count"] > max_requests:
                    route.abort("blockedbyclient")
                    return
                if bytes_counter["count"] > max_bytes:
                    blocked_redirect_reason = f"Response byte cap ({max_bytes} bytes) exceeded."
                    route.abort("blockedbyclient")
                    return
                if len(redirect_chain) > 10:
                    blocked_redirect_reason = "Exceeded maximum navigation redirect limit (10)."
                    route.abort("blockedbyclient")
                    return
                if req.method.upper() not in {"GET", "HEAD"}:
                    route.abort("blockedbyclient")
                    return
                if any(req_url.lower().split("?", 1)[0].endswith(ext) for ext in DANGEROUS_DOWNLOAD_EXTENSIONS):
                    blocked_redirect_reason = "Download request blocked by read-only policy."
                    route.abort("blockedbyclient")
                    return

                check = validate_url_safety(req_url, resolve_dns=True, dns_resolver=dns_resolver)
                if not check.get("safe"):
                    blocked_redirect_reason = check.get("reason")
                    route.abort("blockedbyclient")
                    return
                # Guard against DNS rebinding on initial host across sub-requests/redirects
                if check.get("hostname") == safety.get("hostname") and initial_ips:
                    new_ips = set(check.get("resolved_ips") or [])
                    if new_ips and not new_ips.issubset(initial_ips):
                        blocked_redirect_reason = (
                            "DNS rebinding protection triggered: hostname resolved IP changed mid-session."
                        )
                        route.abort("blockedbyclient")
                        return
                route.continue_()

            def _on_response(resp):
                nonlocal main_http_status, blocked_redirect_reason
                try:
                    if resp.request.is_navigation_request():
                        redirect_chain.append(
                            {"url": defang_text(resp.url), "status": resp.status}
                        )
                        main_http_status = resp.status
                        if len(redirect_chain) > 10:
                            blocked_redirect_reason = "Exceeded maximum navigation redirect limit (10)."
                    hdr_len = resp.headers.get("content-length")
                    if hdr_len and hdr_len.isdigit():
                        bytes_counter["count"] += int(hdr_len)
                except Exception:
                    pass

            page.route("**/*", _route_guard)
            if hasattr(page, "route_web_socket"):
                page.route_web_socket("**/*", lambda ws: ws.close())
            page.on("response", _on_response)

            try:
                response = page.goto(target_url, wait_until="domcontentloaded", timeout=timeout_ms)
                if response and main_http_status is None:
                    main_http_status = response.status
                if bytes_counter["count"] > max_bytes:
                    raise RuntimeError(f"Page response exceeded {max_bytes} byte resource cap.")

                final_url = page.url or target_url
                final_safety = validate_url_safety(final_url, resolve_dns=True, dns_resolver=dns_resolver)
                if not final_safety.get("safe"):
                    raise RuntimeError(f"Final URL failed safety check: {final_safety.get('reason')}")

                dom_data = page.evaluate(DOM_EXTRACTION_JS) or {}
                visible_text = dom_data.get("visibleText") or ""
                extracted_links = dom_data.get("links") or []
                dom_extracted = _extract_dom_payment_and_contacts(visible_text, extracted_links)

                # Capture genuine full-page screenshot PNG
                shot_meta: Dict[str, Any]
                try:
                    png_bytes = page.screenshot(full_page=True, type="png", timeout=min(timeout_ms, 8000))
                    if not png_bytes:
                        raise RuntimeError("Empty screenshot buffer returned by browser.")
                    shot_meta = _save_screenshot_bytes(png_bytes)
                except Exception as shot_exc:
                    shot_meta = {
                        "screenshot_captured": False,
                        "screenshot_status": "failed",
                        "evidence_code": None,
                        "storage_path": None,
                        "sha256_hash": None,
                        "screenshot_url": None,
                        "error": f"Screenshot capture failed: {type(shot_exc).__name__}",
                    }

                return {
                    "inspection_code": inspection_code,
                    "canonical_domain": canonical_domain,
                    "defanged_domain": defanged_dom,
                    "original_url_defanged": defanged_orig,
                    "final_url_defanged": defang_text(final_url),
                    "inspection_status": "completed",
                    "http_status_code": main_http_status,
                    "page_title": dom_data.get("title") or None,
                    "redirect_chain": redirect_chain,
                    "extracted_metadata": {
                        "meta_description": dom_data.get("metaDescription") or "",
                        "canonical_href": defang_text(dom_data.get("canonicalHref") or ""),
                        "visible_text_excerpt": visible_text,
                        "masked_contacts": dom_extracted["masked_contacts"],
                        "links_count": len(extracted_links),
                        "defanged_sample_links": dom_extracted["defanged_links"],
                        "requests_made": request_counter["count"],
                    },
                    "dom_signals": {
                        "forms_count": int(dom_data.get("formsCount") or 0),
                        "has_login_form": bool(dom_data.get("hasPasswordField")),
                        "has_otp_input": bool(dom_data.get("hasOtpField")),
                        "input_count": int(dom_data.get("inputCount") or 0),
                    },
                    "payment_modes": dom_extracted["payment_modes"],
                    "screenshot_captured": shot_meta["screenshot_captured"],
                    "screenshot_status": shot_meta["screenshot_status"],
                    "screenshot_evidence_code": shot_meta["evidence_code"],
                    "screenshot_sha256": shot_meta["sha256_hash"],
                    "screenshot_url": shot_meta["screenshot_url"],
                    "storage_path": shot_meta["storage_path"],
                    "error_detail": shot_meta.get("error"),
                    "inspected_at": now_iso,
                }
            except PlaywrightTimeoutError:
                return {
                    "inspection_code": inspection_code,
                    "canonical_domain": canonical_domain,
                    "defanged_domain": defanged_dom,
                    "original_url_defanged": defanged_orig,
                    "final_url_defanged": None,
                    "inspection_status": "timeout",
                    "http_status_code": main_http_status,
                    "page_title": None,
                    "redirect_chain": redirect_chain,
                    "extracted_metadata": {},
                    "dom_signals": {},
                    "payment_modes": [],
                    "screenshot_captured": False,
                    "screenshot_status": "failed",
                    "screenshot_evidence_code": None,
                    "screenshot_sha256": None,
                    "screenshot_url": None,
                    "storage_path": None,
                    "error_detail": f"Navigation timed out after {timeout_ms}ms.",
                    "inspected_at": now_iso,
                }
            except Exception as nav_exc:
                err_status = "blocked_ssrf" if blocked_redirect_reason else "inaccessible"
                return {
                    "inspection_code": inspection_code,
                    "canonical_domain": canonical_domain,
                    "defanged_domain": defanged_dom,
                    "original_url_defanged": defanged_orig,
                    "final_url_defanged": None,
                    "inspection_status": err_status,
                    "http_status_code": main_http_status,
                    "page_title": None,
                    "redirect_chain": redirect_chain,
                    "extracted_metadata": {},
                    "dom_signals": {},
                    "payment_modes": [],
                    "screenshot_captured": False,
                    "screenshot_status": "blocked_safety_check" if blocked_redirect_reason else "failed",
                    "screenshot_evidence_code": None,
                    "screenshot_sha256": None,
                    "screenshot_url": None,
                    "storage_path": None,
                    "error_detail": blocked_redirect_reason or f"{type(nav_exc).__name__}: {str(nav_exc)[:220]}",
                    "inspected_at": now_iso,
                }
            finally:
                try:
                    context.close()
                except Exception:
                    pass
                try:
                    browser.close()
                except Exception:
                    pass
    except Exception as outer_exc:
        return {
            "inspection_code": inspection_code,
            "canonical_domain": canonical_domain,
            "defanged_domain": defanged_dom,
            "original_url_defanged": defanged_orig,
            "final_url_defanged": None,
            "inspection_status": "failed",
            "http_status_code": None,
            "page_title": None,
            "redirect_chain": [],
            "extracted_metadata": {},
            "dom_signals": {},
            "payment_modes": [],
            "screenshot_captured": False,
            "screenshot_status": "failed",
            "screenshot_evidence_code": None,
            "screenshot_sha256": None,
            "screenshot_url": None,
            "storage_path": None,
            "error_detail": f"Browser launch failed: {type(outer_exc).__name__}: {str(outer_exc)[:200]}",
            "inspected_at": now_iso,
        }
