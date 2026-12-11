import json
import math
import os
import re
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import firebase_admin
import torch
import torch.nn as nn
from fastapi import FastAPI, HTTPException
from firebase_admin import credentials, db
from pydantic import BaseModel, EmailStr

from models import BiLSTMEncoder, LGNGraphModel

try:
  import google.generativeai as genai
except ImportError:
  genai = None


class AnalyzeSiteRequest(BaseModel):
  url: str
  page_content: str
  emails: list[str] = []


class AnalyzeSiteResponse(BaseModel):
  probability: float
  historical_count: int
  global_community_reports: int
  is_blacklisted: bool
  requires_full_warning: bool
  reason: str
  detected_patterns: list[str]
  risk_summary: str
  url_risk_signals: list[str]


class ReportSpamRequest(BaseModel):
  url: str
  reason: str
  reporter_email: EmailStr | None = None
  successful_catches: int = 0


class CheckUrlRequest(BaseModel):
  url: str


class FirebaseDataManager:
  def __init__(self, trusted_path: Path, fallback_path: Path) -> None:
    self.trusted_path = trusted_path
    self.fallback_path = fallback_path
    self._cache_ttl_seconds = 60
    self._lock = threading.Lock()
    self._check_cache: dict[str, tuple[float, dict]] = {}
    self._global_url_cache: set[str] = set()
    self._firebase_enabled = self._initialize_firebase()
    if not self.fallback_path.exists():
      self.fallback_path.write_text("[]", encoding="utf-8")
    self._trusted_db = self._load_trusted_db()

  def _initialize_firebase(self) -> bool:
    cred_path = os.getenv("FIREBASE_CREDENTIALS")
    db_url = os.getenv("FIREBASE_DB_URL")
    if not cred_path or not db_url:
      return False
    try:
      if not firebase_admin._apps:
        cred = credentials.Certificate(cred_path)
        firebase_admin.initialize_app(cred, {"databaseURL": db_url})
      return True
    except Exception:
      return False

  def _read_fallback_records(self) -> list[dict]:
    try:
      with self.fallback_path.open("r", encoding="utf-8") as file:
        data = json.load(file)
      return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
      return []

  def _write_fallback_records(self, records: list[dict]) -> None:
    tmp_path = self.fallback_path.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8") as file:
      json.dump(records, file, indent=2)
    tmp_path.replace(self.fallback_path)

  def _load_trusted_db(self) -> list[dict]:
    if not self.trusted_path.exists():
      return []
    try:
      with self.trusted_path.open("r", encoding="utf-8") as file:
        data = json.load(file)
      return data if isinstance(data, list) else []
    except json.JSONDecodeError:
      return []

  def _is_cache_fresh(self, cached_at: float) -> bool:
    return (time.time() - cached_at) < self._cache_ttl_seconds

  def _calculate_trust_score(self, reporter_email: str | None, successful_catches: int) -> float:
    score = 0.0
    if reporter_email:
      score += 0.6
    score += min(0.4, max(0, successful_catches) * 0.05)
    return round(min(score, 1.0), 2)

  def _evaluate_firebase_reports(self, domain: str) -> dict:
    if not self._firebase_enabled:
      records = self._read_fallback_records()
      matched = [item for item in records if extract_domain(str(item.get("url", ""))) == domain]
      report_count = len(matched)
      trusted_report_count = len([item for item in matched if float(item.get("trust_score", 0)) >= 0.75])
      medium_trust_count = len([item for item in matched if float(item.get("trust_score", 0)) >= 0.5])
      return {
        "historical_count": report_count,
        "is_blacklisted": trusted_report_count >= 1 or medium_trust_count >= 3,
        "requires_full_warning": trusted_report_count >= 2,
        "trusted_report_count": trusted_report_count,
        "medium_trust_count": medium_trust_count,
        "reason": "Community-reported domain" if report_count > 0 else "No known blacklist match"
      }

    ref = db.reference("global_spam_list")
    records = ref.order_by_child("domain").equal_to(domain).limit_to_last(50).get() or {}
    report_count = len(records)
    trusted_report_count = 0
    for item in records.values():
      trust_score = float(item.get("trust_score", 0))
      if trust_score >= 0.75:
        trusted_report_count += 1
    medium_trust_count = len([item for item in records.values() if float(item.get("trust_score", 0)) >= 0.5])
    is_blacklisted = trusted_report_count >= 1 or medium_trust_count >= 3
    requires_full_warning = trusted_report_count >= 2
    reason = "Community-reported domain" if is_blacklisted else "No known blacklist match"
    return {
      "historical_count": report_count,
      "is_blacklisted": is_blacklisted,
      "requires_full_warning": requires_full_warning,
      "trusted_report_count": trusted_report_count,
      "medium_trust_count": medium_trust_count,
      "reason": reason
    }

  def sync_latest_urls(self, limit: int = 1000) -> list[str]:
    if not self._firebase_enabled:
      records = self._read_fallback_records()
      sorted_records = sorted(records, key=lambda x: int(x.get("reported_at_epoch", 0)), reverse=True)
      urls = [str(item.get("url", "")).strip() for item in sorted_records[:limit] if str(item.get("url", "")).strip()]
      with self._lock:
        self._global_url_cache = set(urls)
      return urls

    ref = db.reference("global_spam_list")
    data = ref.order_by_child("reported_at_epoch").limit_to_last(limit).get() or {}
    urls: list[str] = []
    for item in data.values():
      url = str(item.get("url", "")).strip()
      if url:
        urls.append(url)
    with self._lock:
      self._global_url_cache = set(urls)
    return urls

  def check_url(self, url: str) -> dict:
    domain = extract_domain(url)
    if not domain:
      return {
        "historical_count": 0,
        "is_blacklisted": False,
        "requires_full_warning": False,
        "reason": "Invalid URL"
      }

    with self._lock:
      cached = self._check_cache.get(domain)
      if cached and self._is_cache_fresh(cached[0]):
        return cached[1]

    firebase_result = self._evaluate_firebase_reports(domain)
    trusted_historical_count = 0
    trusted_reason = firebase_result["reason"]
    for item in self._trusted_db:
      item_domain = str(item.get("domain", "")).strip().lower()
      if item_domain and (domain == item_domain or domain.endswith("." + item_domain)):
        trusted_historical_count += int(item.get("historical_count", 0))
        trusted_reason = str(item.get("reason", "Known Phishing Domain"))

    combined = {
      "historical_count": int(firebase_result["historical_count"] + trusted_historical_count),
      "is_blacklisted": bool(firebase_result["is_blacklisted"] or trusted_historical_count > 0),
      "requires_full_warning": bool(
        firebase_result["requires_full_warning"] or trusted_historical_count >= 10
      ),
      "trusted_report_count": int(firebase_result.get("trusted_report_count", 0)),
      "medium_trust_count": int(firebase_result.get("medium_trust_count", 0)),
      "reason": trusted_reason if trusted_historical_count > 0 else firebase_result["reason"]
    }

    with self._lock:
      self._check_cache[domain] = (time.time(), combined)
    return combined

  def report_spam(
    self,
    url: str,
    reason: str,
    reporter_email: str | None,
    successful_catches: int
  ) -> dict:
    domain = extract_domain(url)
    if not domain:
      raise HTTPException(status_code=400, detail="Invalid URL.")
    trust_score = self._calculate_trust_score(reporter_email, successful_catches)
    now = datetime.now(timezone.utc)
    record = {
      "url": url,
      "domain": domain,
      "reason": reason,
      "reporter_email": reporter_email or "",
      "successful_catches": successful_catches,
      "trust_score": trust_score,
      "reported_at": now.isoformat(),
      "reported_at_epoch": int(now.timestamp())
    }
    if self._firebase_enabled:
      ref = db.reference("global_spam_list")
      pushed = ref.push(record)
      record_id = pushed.key
    else:
      with self._lock:
        records = self._read_fallback_records()
        record_id = f"local_{int(now.timestamp() * 1000)}"
        records.append({"id": record_id, **record})
        self._write_fallback_records(records)

    with self._lock:
      self._check_cache.pop(domain, None)
      self._global_url_cache.add(url)
    return {"id": record_id, "storage_mode": "firebase" if self._firebase_enabled else "local-fallback", **record}

  def list_recent_reports(self, limit: int = 50) -> list[dict]:
    safe_limit = max(1, min(limit, 200))
    if self._firebase_enabled:
      ref = db.reference("global_spam_list")
      data = ref.order_by_child("reported_at_epoch").limit_to_last(safe_limit).get() or {}
      items: list[dict] = []
      for key, value in data.items():
        item = value if isinstance(value, dict) else {}
        item["id"] = key
        items.append(item)
      items.sort(key=lambda x: int(x.get("reported_at_epoch", 0)), reverse=True)
      return items

    records = self._read_fallback_records()
    records.sort(key=lambda x: int(x.get("reported_at_epoch", 0)), reverse=True)
    return records[:safe_limit]

  def public_stats(self) -> dict[str, object]:
    latest = self.list_recent_reports(limit=1000)
    unique_domains = {extract_domain(str(item.get("url", ""))) for item in latest if item.get("url")}
    avg_trust = 0.0
    if latest:
      avg_trust = round(sum(float(item.get("trust_score", 0)) for item in latest) / len(latest), 3)
    return {
      "total_reports": len(latest),
      "unique_domains": len([d for d in unique_domains if d]),
      "average_trust_score": avg_trust,
      "storage_mode": "firebase" if self._firebase_enabled else "local-fallback"
    }


BASE_DIR = Path(__file__).resolve().parent
TRUSTED_DB_PATH = BASE_DIR / "trusted_spam_database.json"
FALLBACK_REPORTS_PATH = BASE_DIR / "global_spam_fallback.json"
DOMAIN_RISK_PATTERNS_PATH = BASE_DIR / "data" / "financial_domain_risk_patterns.json"


def _load_domain_risk_patterns() -> dict:
  if not DOMAIN_RISK_PATTERNS_PATH.exists():
    return {
      "financial_bait_keywords": [],
      "suspicious_tlds": [],
      "typosquat_fragments": []
    }
  try:
    with DOMAIN_RISK_PATTERNS_PATH.open("r", encoding="utf-8") as file:
      data = json.load(file)
    return data if isinstance(data, dict) else {}
  except json.JSONDecodeError:
    return {}


DOMAIN_RISK_PATTERNS = _load_domain_risk_patterns()

app = FastAPI(title="Financial Spam Detection API")
data_manager = FirebaseDataManager(TRUSTED_DB_PATH, FALLBACK_REPORTS_PATH)
LOW_RISK_ALLOWED_DOMAINS = {
  "google.com",
  "www.google.com",
  "gmail.com",
  "youtube.com",
  "www.youtube.com",
  "microsoft.com",
  "www.microsoft.com",
  "github.com",
  "www.github.com",
  "openai.com",
  "www.openai.com"
}

text_encoder = BiLSTMEncoder(vocab_size=5000, embed_dim=64, hidden_dim=64)
graph_encoder = LGNGraphModel(in_features=32, hidden_features=64, out_features=64)
classifier = nn.Linear(text_encoder.output_dim + graph_encoder.output_dim, 1)

text_encoder.eval()
graph_encoder.eval()
classifier.eval()


def extract_domain(url: str) -> str:
  parsed = urlparse(url if "://" in url else "https://" + url)
  return parsed.netloc.lower().strip()


def text_to_token_ids(text: str, max_len: int = 128, vocab_size: int = 5000) -> torch.Tensor:
  clean = text.lower().strip() or "empty"
  ids = [(ord(char) % (vocab_size - 1)) + 1 for char in clean[:max_len]]
  if len(ids) < max_len:
    ids.extend([0] * (max_len - len(ids)))
  return torch.tensor([ids], dtype=torch.long)


def build_graph_inputs(url: str, emails: list[str]) -> tuple[torch.Tensor, torch.Tensor]:
  domain = extract_domain(url)
  domain_seed = abs(hash(domain)) % (2**31)
  generator = torch.Generator().manual_seed(domain_seed)
  num_nodes = max(4, min(10, 2 + len(emails)))
  node_features = torch.randn(num_nodes, 32, generator=generator)

  adjacency = torch.zeros(num_nodes, num_nodes)
  for i in range(num_nodes):
    adjacency[i, i] = 1.0
    adjacency[i, (i + 1) % num_nodes] = 1.0
    adjacency[(i + 1) % num_nodes, i] = 1.0
  return node_features, adjacency


def detect_patterns(url: str, page_content: str, emails: list[str]) -> list[str]:
  patterns: list[str] = []
  text = page_content.lower()
  suspicious_terms = [
    "urgent transfer",
    "guaranteed return",
    "investment opportunity",
    "verify account",
    "password reset",
    "crypto giveaway"
  ]
  for term in suspicious_terms:
    if term in text:
      patterns.append(f"text:{term}")

  for email in emails:
    lowered = email.lower()
    if any(key in lowered for key in ["support", "verify", "finance", "wallet"]):
      patterns.append(f"email:{lowered}")

  domain = extract_domain(url)
  risky_fragments = ["secure", "verify", "wallet", "update", "bonus", "instant"]
  if any(fragment in domain for fragment in risky_fragments):
    patterns.append(f"url:{domain}")

  return patterns


def shannon_entropy(label: str) -> float:
  if not label:
    return 0.0
  freq: dict[str, int] = {}
  for char in label:
    freq[char] = freq.get(char, 0) + 1
  total = len(label)
  entropy = 0.0
  for count in freq.values():
    probability = count / total
    entropy -= probability * math.log2(probability)
  return entropy


def lexical_domain_risk(domain: str) -> tuple[float, list[str]]:
  signals: list[str] = []
  if not domain:
    return 0.0, signals

  host = domain.lower().strip()
  if ":" in host:
    host = host.split(":")[0]
  labels = [part for part in host.split(".") if part]
  if not labels:
    return 0.0, signals

  registered = labels[-2] if len(labels) >= 2 else labels[0]
  score = 0.0

  for keyword in DOMAIN_RISK_PATTERNS.get("financial_bait_keywords", []):
    if keyword in host:
      score += 0.07
      signals.append(f"domain_keyword:{keyword}")

  score = min(score, 0.32)

  for tld in DOMAIN_RISK_PATTERNS.get("suspicious_tlds", []):
    normalized = tld if tld.startswith(".") else f".{tld}"
    if host.endswith(normalized):
      score += 0.2
      signals.append(f"suspicious_tld:{normalized}")
      break

  for fragment in DOMAIN_RISK_PATTERNS.get("typosquat_fragments", []):
    if fragment in host:
      score += 0.12
      signals.append(f"typosquat:{fragment}")

  digit_count = sum(1 for char in registered if char.isdigit())
  if digit_count >= 3:
    score += 0.12
    signals.append("domain:many_digits_in_label")

  if re.search(r"[a-z]{4,}\d{3,}", registered, re.I):
    score += 0.18
    signals.append("domain:financial_name_plus_digit_suffix")

  label_entropy = shannon_entropy(registered)
  if len(registered) >= 16 and label_entropy >= 3.15:
    score += 0.1
    signals.append("domain:high_entropy_label")

  if len(registered) >= 22:
    score += 0.06
    signals.append("domain:very_long_label")

  return min(score, 0.88), signals


def dns_resolution_signals(domain: str) -> tuple[str, float, list[str]]:
  if not domain:
    return "unknown", 0.0, []
  host = domain.split(":")[0].lower().strip()
  try:
    socket.getaddrinfo(host, None)
    return "resolved", 0.0, []
  except socket.gaierror:
    return "nxdomain", 0.22, ["dns:nxdomain_or_unreachable"]


def gemini_url_only_assessment(url: str, signals: list[str]) -> tuple[float | None, str | None]:
  api_key = os.getenv("GOOGLE_API_KEY", "")
  if not genai or not api_key:
    return None, None
  try:
    genai.configure(api_key=api_key)
    model = genai.GenerativeModel("gemini-1.5-flash")
    prompt = (
      "Financial phishing analyst. Using ONLY the hostname/URL (no page content), estimate phishing risk.\n"
      "Reply exactly one line in this format:\n"
      "SCORE:NN|SUMMARY:one short sentence\n"
      "NN must be an integer 0-100.\n"
      f"URL: {url}\n"
      f"Signals: {', '.join(signals[:16]) if signals else 'none'}"
    )
    response = model.generate_content(prompt)
    text = (response.text or "").strip()
    match = re.search(r"SCORE:\s*(\d{1,3})", text, re.I)
    if not match:
      return None, text[:240]
    score = int(match.group(1))
    score = max(0, min(100, score)) / 100.0
    summary_match = re.search(r"SUMMARY:\s*(.+)", text, re.I)
    summary = summary_match.group(1).strip() if summary_match else text.split("|")[-1].strip()
    return score, summary[:240]
  except Exception:
    return None, None


def generate_risk_summary(
  url: str,
  patterns: list[str],
  reason: str,
  url_signals: list[str],
  dns_status: str,
  gemini_summary: str | None
) -> str:
  if reason.startswith("Trusted high-reputation domain"):
    return "This domain has high baseline reputation and currently lacks verified community evidence of financial spam."

  if gemini_summary:
    return gemini_summary

  api_key = os.getenv("GOOGLE_API_KEY", "")
  if genai and api_key and (patterns or url_signals):
    try:
      genai.configure(api_key=api_key)
      model = genai.GenerativeModel("gemini-1.5-flash")
      prompt = (
        "You are a financial phishing risk analyst. "
        "Generate exactly one concise sentence explaining risk for this URL.\n"
        f"URL: {url}\n"
        f"Page/text signals: {', '.join(patterns) if patterns else 'none'}\n"
        f"URL structure signals: {', '.join(url_signals) if url_signals else 'none'}\n"
        f"DNS: {dns_status}\n"
        f"Community intel: {reason}"
      )
      response = model.generate_content(prompt)
      text = (response.text or "").strip()
      if text:
        return text.split("\n")[0][:240]
    except Exception:
      pass

  domain = extract_domain(url)
  combined = patterns + url_signals
  if combined:
    return (
      f"The hostname {domain} triggers automated financial-phishing heuristics ({combined[0]}). "
      "Treat with caution until independently verified."
    )
  if dns_status == "nxdomain":
    return (
      f"The hostname {domain} did not resolve (DNS failure), which is common for short-lived scam infrastructure."
    )
  return (
    f"Limited signals for {domain}; monitor community reports and avoid entering credentials without verification."
  )


@app.get("/health")
def health() -> dict[str, str]:
  return {"status": "ok"}


@app.get("/api/spam_sync")
def spam_sync(limit: int = 1000) -> dict[str, object]:
  safe_limit = max(10, min(1000, limit))
  urls = data_manager.sync_latest_urls(safe_limit)
  return {"count": len(urls), "urls": urls}


@app.post("/api/analyze_site", response_model=AnalyzeSiteResponse)
def analyze_site(payload: AnalyzeSiteRequest) -> AnalyzeSiteResponse:
  if not payload.url.strip():
    raise HTTPException(status_code=400, detail="URL is required.")

  domain = extract_domain(payload.url)
  db_result = data_manager.check_url(payload.url)
  patterns = detect_patterns(payload.url, payload.page_content, payload.emails)
  lexical_score, lexical_signals = lexical_domain_risk(domain)
  dns_status, dns_boost, dns_signals = dns_resolution_signals(domain)
  url_risk_signals = list(dict.fromkeys([*lexical_signals, *dns_signals]))

  token_ids = text_to_token_ids(payload.page_content)
  node_features, adjacency = build_graph_inputs(payload.url, payload.emails)

  with torch.no_grad():
    text_embedding = text_encoder(token_ids)
    graph_embedding = graph_encoder(node_features, adjacency)
    fused = torch.cat([text_embedding, graph_embedding], dim=1)
    raw_model_probability = torch.sigmoid(classifier(fused)).item()

  # Calibrated scoring: NN is auxiliary; URL intelligence + community data dominate.
  model_signal = max(0.0, (raw_model_probability - 0.5) * 0.12)
  base_risk = 0.02
  pattern_boost = min(0.35, 0.06 * len(patterns))
  trusted_reports = int(db_result.get("trusted_report_count", 0))
  medium_reports = int(db_result.get("medium_trust_count", 0))
  report_boost = min(0.55, trusted_reports * 0.22 + max(0, medium_reports - trusted_reports) * 0.06)
  trusted_db_boost = 0.28 if "Known" in str(db_result["reason"]) or "Phishing" in str(db_result["reason"]) else 0.0

  probability = (
    base_risk
    + model_signal
    + pattern_boost
    + report_boost
    + trusted_db_boost
    + lexical_score
    + dns_boost
  )

  gemini_score, gemini_line_summary = gemini_url_only_assessment(
    payload.url,
    url_risk_signals + patterns[:8]
  )
  if gemini_score is not None:
    probability = 0.5 * probability + 0.5 * gemini_score

  probability = max(0.0, min(1.0, probability))

  stats_snapshot = data_manager.public_stats()
  global_total = int(stats_snapshot.get("total_reports", 0))

  # Strong guardrail only for known-good domains (search engines, major brands).
  if domain in LOW_RISK_ALLOWED_DOMAINS and trusted_reports == 0 and "Known" not in str(db_result["reason"]):
    probability = min(probability, 0.12)
    if not patterns and not lexical_signals and dns_status != "nxdomain":
      db_result["is_blacklisted"] = False
      db_result["reason"] = "Trusted high-reputation domain with insufficient verified spam evidence"

  summary = generate_risk_summary(
    payload.url,
    patterns,
    str(db_result["reason"]),
    url_risk_signals,
    dns_status,
    gemini_line_summary
  )

  return AnalyzeSiteResponse(
    probability=float(probability),
    historical_count=int(db_result["historical_count"]),
    global_community_reports=global_total,
    is_blacklisted=bool(db_result["is_blacklisted"]),
    requires_full_warning=bool(db_result["requires_full_warning"]),
    reason=str(db_result["reason"]),
    detected_patterns=(patterns + url_risk_signals)[:12],
    risk_summary=summary,
    url_risk_signals=url_risk_signals[:12]
  )


@app.post("/api/report_spam")
def report_spam(payload: ReportSpamRequest) -> dict[str, object]:
  url = payload.url.strip()
  reason = payload.reason.strip() or "User flagged as financial spam"
  if not url:
    raise HTTPException(status_code=400, detail="URL is required.")

  record = data_manager.report_spam(
    url=url,
    reason=reason,
    reporter_email=str(payload.reporter_email) if payload.reporter_email else None,
    successful_catches=payload.successful_catches
  )
  return {"status": "reported", "record": record}


@app.post("/api/check_url")
def check_url(payload: CheckUrlRequest) -> dict[str, object]:
  result = data_manager.check_url(payload.url.strip())
  return {
    "is_reported": bool(result["is_blacklisted"]),
    "requires_full_warning": bool(result["requires_full_warning"]),
    "historical_count": int(result["historical_count"]),
    "reason": str(result["reason"])
  }


@app.get("/api/public/reports")
def public_reports(limit: int = 50) -> dict[str, object]:
  return {"reports": data_manager.list_recent_reports(limit)}


@app.get("/api/public/stats")
def public_stats() -> dict[str, object]:
  return data_manager.public_stats()
