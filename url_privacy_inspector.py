from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


TRACKING_PARAMS: dict[str, tuple[str, str]] = {
    "utm_source": ("medium", "广告/活动归因参数"),
    "utm_medium": ("medium", "广告/活动归因参数"),
    "utm_campaign": ("medium", "广告/活动归因参数"),
    "utm_term": ("medium", "广告/活动归因参数"),
    "utm_content": ("medium", "广告/活动归因参数"),
    "utm_id": ("medium", "广告/活动归因参数"),
    "gclid": ("medium", "Google 广告点击追踪 ID"),
    "dclid": ("medium", "Google 展示广告点击追踪 ID"),
    "gbraid": ("medium", "Google 广告点击追踪 ID"),
    "wbraid": ("medium", "Google 广告点击追踪 ID"),
    "fbclid": ("medium", "Meta/Facebook 点击追踪 ID"),
    "msclkid": ("medium", "Microsoft/Bing 点击追踪 ID"),
    "twclid": ("medium", "Twitter/X 点击追踪 ID"),
    "mc_cid": ("medium", "Mailchimp 邮件活动 ID"),
    "mc_eid": ("high", "Mailchimp 订阅者标识，可能关联个人"),
    "_hsenc": ("medium", "HubSpot 邮件追踪参数"),
    "_hsmi": ("medium", "HubSpot 邮件追踪参数"),
    "igshid": ("medium", "Instagram 分享/追踪参数"),
    "spm": ("medium", "电商/内容平台常见行为追踪参数"),
    "ref": ("low", "来源参数，可能泄露来源上下文"),
    "ref_src": ("low", "来源参数，可能泄露来源上下文"),
    "source": ("low", "来源参数，可能泄露来源上下文"),
    "campaign": ("low", "活动来源参数"),
    "share_id": ("medium", "分享 ID，可能关联分享者或分享渠道"),
    "si": ("medium", "分享/会话标识，可能关联用户或设备"),
    "feature": ("low", "平台功能入口标记"),
}

SENSITIVE_NAME_HINTS = {
    "email",
    "mail",
    "e-mail",
    "phone",
    "mobile",
    "tel",
    "user",
    "userid",
    "user_id",
    "uid",
    "openid",
    "unionid",
    "account",
    "token",
    "access_token",
    "auth",
    "session",
    "sid",
    "key",
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?\d[\d\s().-]{7,}\d$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
BASE64ISH_RE = re.compile(r"^[A-Za-z0-9_-]{24,}={0,2}$")


@dataclass(frozen=True)
class ParameterFinding:
    name: str
    value: str
    level: str
    reason: str
    removable: bool


@dataclass(frozen=True)
class UrlReport:
    url: str
    risk: str
    findings: list[ParameterFinding]
    clean_url: str


def risk_rank(level: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(level, 0)


def merge_risk(*levels: str) -> str:
    best = max((risk_rank(level), level) for level in levels)[1] if levels else "low"
    return best


def analyze_param(name: str, value: str) -> ParameterFinding:
    normalized = name.lower()

    if normalized in TRACKING_PARAMS:
        level, reason = TRACKING_PARAMS[normalized]
        return ParameterFinding(name, value, level, reason, removable=True)

    if normalized.startswith("utm_"):
        return ParameterFinding(name, value, "medium", "广告/活动归因参数", removable=True)

    if normalized in SENSITIVE_NAME_HINTS:
        return ParameterFinding(name, value, "high", "参数名暗示包含个人标识、认证信息或会话信息", removable=False)

    if EMAIL_RE.match(value):
        return ParameterFinding(name, value, "high", "参数值看起来像邮箱地址", removable=False)

    if PHONE_RE.match(value):
        return ParameterFinding(name, value, "high", "参数值看起来像手机号/电话号码", removable=False)

    if UUID_RE.match(value):
        return ParameterFinding(name, value, "medium", "参数值看起来像 UUID，可能是可关联标识符", removable=False)

    if LONG_HEX_RE.match(value):
        return ParameterFinding(name, value, "medium", "参数值是较长十六进制串，可能是 token 或追踪 ID", removable=False)

    if BASE64ISH_RE.match(value) and any(ch.isalpha() for ch in value) and any(ch.isdigit() for ch in value):
        return ParameterFinding(name, value, "medium", "参数值像长 token/Base64 片段，建议确认来源", removable=False)

    return ParameterFinding(name, value, "low", "未命中特定规则，通常风险较低", removable=False)


def clean_url(url: str, findings: list[ParameterFinding]) -> str:
    split = urlsplit(url)
    removable_names = {finding.name for finding in findings if finding.removable}
    kept = [(name, value) for name, value in parse_qsl(split.query, keep_blank_values=True) if name not in removable_names]
    new_query = urlencode(kept, doseq=True)
    return urlunsplit((split.scheme, split.netloc, split.path, new_query, split.fragment))


def analyze_url(url: str) -> UrlReport:
    split = urlsplit(url)
    pairs = parse_qsl(split.query, keep_blank_values=True)
    findings = [analyze_param(name, value) for name, value in pairs]
    risk = merge_risk(*(finding.level for finding in findings)) if findings else "low"
    return UrlReport(url=url, risk=risk, findings=findings, clean_url=clean_url(url, findings))


def read_urls(args: argparse.Namespace) -> list[str]:
    urls: list[str] = []
    if args.input:
        with open(args.input, "r", encoding="utf-8") as file:
            urls.extend(line.strip() for line in file if line.strip())
    urls.extend(args.urls)
    if not urls:
        stdin_text = sys.stdin.read().strip()
        if stdin_text:
            urls.extend(line.strip() for line in stdin_text.splitlines() if line.strip())
    return urls


def report_to_text(report: UrlReport) -> str:
    lines = [f"URL: {report.url}", f"Risk: {report.risk}", "", "Parameters:"]
    if not report.findings:
        lines.append("- 无查询参数")
    for finding in report.findings:
        lines.extend(
            [
                f"- {finding.name}={finding.value}",
                f"  level: {finding.level}",
                f"  reason: {finding.reason}",
                f"  removable: {'yes' if finding.removable else 'manual-review'}",
            ]
        )
    lines.extend(["", "Clean URL:", report.clean_url])
    return "\n".join(lines)


def as_json(reports: Iterable[UrlReport]) -> str:
    return json.dumps([asdict(report) for report in reports], ensure_ascii=False, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect URL query parameters for privacy and tracking risks.")
    parser.add_argument("urls", nargs="*", help="URL(s) to inspect")
    parser.add_argument("-i", "--input", help="Read URLs from a UTF-8 text file, one URL per line")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of a text report")
    parser.add_argument("--clean-only", action="store_true", help="Only print cleaned URL(s)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    urls = read_urls(args)
    if not urls:
        parser.error("请提供至少一个 URL，或从 stdin/--input 输入")

    reports = [analyze_url(url) for url in urls]
    if args.clean_only:
        print("\n".join(report.clean_url for report in reports))
    elif args.json:
        print(as_json(reports))
    else:
        print("\n\n---\n\n".join(report_to_text(report) for report in reports))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

