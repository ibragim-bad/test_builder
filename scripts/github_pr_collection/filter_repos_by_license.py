#!/usr/bin/env python3
"""
Deduplicate repository lists and filter repositories by license.

The script is intended to run before fetch_prs.py. It reads repository slugs
from a text file, normalizes and deduplicates them, queries the GitHub GraphQL
API for repository metadata, and writes only repositories that pass the license
policy to the output file.

Usage:
    export GITHUB_TOKEN=<your-github-token>
    python filter_repos_by_license.py --repos-file repos_dump.txt --output repos_filtered.txt
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import requests

GRAPHQL_ENDPOINT = "https://api.github.com/graphql"
MAX_RETRIES = 5

DEFAULT_ALLOWED_SPDX: Set[str] = {
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "ISC",
    "MIT",
    "PostgreSQL",
    "Python-2.0",
    "Unlicense",
    "Zlib",
}

DEFAULT_DENIED_SPDX: Set[str] = {
    "AGPL-1.0",
    "AGPL-1.0-only",
    "AGPL-1.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "BUSL-1.1",
    "CC-BY-NC-1.0",
    "CC-BY-NC-2.0",
    "CC-BY-NC-2.5",
    "CC-BY-NC-3.0",
    "CC-BY-NC-4.0",
    "CC-BY-NC-ND-1.0",
    "CC-BY-NC-ND-2.0",
    "CC-BY-NC-ND-2.5",
    "CC-BY-NC-ND-3.0",
    "CC-BY-NC-ND-4.0",
    "CC-BY-NC-SA-1.0",
    "CC-BY-NC-SA-2.0",
    "CC-BY-NC-SA-2.5",
    "CC-BY-NC-SA-3.0",
    "CC-BY-NC-SA-4.0",
    "CC-BY-ND-1.0",
    "CC-BY-ND-2.0",
    "CC-BY-ND-2.5",
    "CC-BY-ND-3.0",
    "CC-BY-ND-4.0",
    "GPL-1.0",
    "GPL-1.0-only",
    "GPL-1.0-or-later",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "SSPL-1.0",
}

REPO_QUERY = """
query ($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    url
    isArchived
    isDisabled
    isFork
    stargazerCount
    pushedAt
    primaryLanguage {
      name
    }
    licenseInfo {
      spdxId
      name
    }
  }
  rateLimit {
    cost
    remaining
    resetAt
  }
}
"""

GITHUB_URL_PATTERN = re.compile(
    r"^(?:https?://)?github\.com/(?P<owner>[^/\s]+)/(?P<name>[^/\s#?]+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RepoInput:
    line_number: int
    original: str
    owner: str
    name: str

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def key(self) -> str:
        return self.slug.lower()


@dataclass(frozen=True)
class RepoMetadata:
    input_repo: RepoInput
    canonical_slug: str
    url: str
    is_archived: bool
    is_disabled: bool
    is_fork: bool
    stars: int
    pushed_at: Optional[str]
    language: Optional[str]
    license_spdx: Optional[str]
    license_name: Optional[str]


@dataclass(frozen=True)
class Rejection:
    reason: str
    line_number: Optional[int]
    repo: Optional[str]
    detail: str


@dataclass(frozen=True)
class QueryResult:
    metadata: Optional[RepoMetadata]
    rejection: Optional[Rejection]
    rate_limit: Optional[Dict[str, Any]]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deduplicate repositories and remove repositories that fail a license policy."
    )
    parser.add_argument(
        "--repos-file",
        required=True,
        help="Input text file with repositories, one per line. The first whitespace-separated token is used.",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Output text file for accepted repository slugs.",
    )
    parser.add_argument(
        "--rejected-jsonl",
        help="Where to write rejected repositories as JSONL (default: <output>_rejected.jsonl).",
    )
    parser.add_argument(
        "--progress-jsonl",
        help=(
            "Intermediate JSONL with one processed record per unique repository "
            "(default: <output>_progress.jsonl). Existing records are reused on restart."
        ),
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=10,
        help="Number of repositories to query in parallel (default: 10).",
    )
    parser.add_argument(
        "--token-env",
        default="GITHUB_TOKEN",
        help="Environment variable that stores the GitHub token (default: GITHUB_TOKEN).",
    )
    parser.add_argument(
        "--license-policy",
        choices=("permissive-only", "deny-known-restrictive"),
        default="permissive-only",
        help=(
            "permissive-only accepts only allowlisted SPDX licenses; "
            "deny-known-restrictive rejects denylisted SPDX licenses. "
            "Both policies reject missing or unknown licenses unless --allow-missing-license is set."
        ),
    )
    parser.add_argument(
        "--allow-spdx",
        action="append",
        default=[],
        help="Additional SPDX id to allow. Can be passed multiple times.",
    )
    parser.add_argument(
        "--deny-spdx",
        action="append",
        default=[],
        help="Additional SPDX id to reject. Can be passed multiple times.",
    )
    parser.add_argument(
        "--allow-missing-license",
        action="store_true",
        help="Allow repositories with no GitHub-detected license.",
    )
    parser.add_argument(
        "--allow-archived",
        action="store_true",
        help="Allow archived repositories.",
    )
    parser.add_argument(
        "--allow-disabled",
        action="store_true",
        help="Allow disabled repositories.",
    )
    return parser.parse_args()


def load_token(env_var: str) -> str:
    token = os.environ.get(env_var)
    if not token:
        raise RuntimeError(
            f"Set the {env_var} environment variable with a GitHub personal access token."
        )
    return token


def normalize_repo_token(token: str) -> Tuple[str, str]:
    token = token.strip().rstrip(",")
    match = GITHUB_URL_PATTERN.match(token)
    if match:
        owner = match.group("owner")
        name = match.group("name")
    else:
        if token.startswith("git@github.com:"):
            token = token.removeprefix("git@github.com:")
        if token.endswith(".git"):
            token = token[:-4]
        parts = token.split("/")
        if len(parts) != 2:
            raise ValueError("expected owner/name or a GitHub repository URL")
        owner, name = parts

    owner = owner.strip()
    name = name.strip()
    if name.endswith(".git"):
        name = name[:-4]
    if not owner or not name:
        raise ValueError("owner and name must be non-empty")
    return owner, name


def load_and_deduplicate_repositories(path: Path) -> Tuple[List[RepoInput], List[Rejection]]:
    repos: List[RepoInput] = []
    rejections: List[Rejection] = []
    seen: Set[str] = set()

    with path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            token = stripped.split()[0]
            try:
                owner, name = normalize_repo_token(token)
            except ValueError as exc:
                rejections.append(
                    Rejection(
                        reason="invalid_slug",
                        line_number=line_number,
                        repo=token,
                        detail=str(exc),
                    )
                )
                continue

            repo = RepoInput(line_number=line_number, original=token, owner=owner, name=name)
            if repo.key in seen:
                rejections.append(
                    Rejection(
                        reason="duplicate",
                        line_number=line_number,
                        repo=repo.slug,
                        detail="duplicate repository slug; first occurrence kept",
                    )
                )
                continue

            seen.add(repo.key)
            repos.append(repo)

    if not repos:
        raise ValueError(f"No valid repositories found in {path}.")
    return repos, rejections


def parse_github_datetime(value: Optional[str]) -> Optional[int]:
    if not value:
        return None
    adjusted = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        return int(datetime.fromisoformat(adjusted).timestamp())
    except ValueError:
        return None


def compute_rate_limit(headers: Dict[str, str]) -> Tuple[int, Optional[int]]:
    remaining = headers.get("X-RateLimit-Remaining")
    reset = headers.get("X-RateLimit-Reset")
    return (
        int(remaining) if remaining is not None else -1,
        int(reset) if reset is not None else None,
    )


def rate_limit_from_payload(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    raw = payload.get("data", {}).get("rateLimit")
    if not raw:
        return None
    reset_at = raw.get("resetAt")
    return {
        "cost": raw.get("cost"),
        "remaining": raw.get("remaining"),
        "reset_at": reset_at,
        "reset_epoch": parse_github_datetime(reset_at),
    }


def rate_limit_from_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    remaining, reset_epoch = compute_rate_limit(headers)
    reset_at = (
        datetime.fromtimestamp(reset_epoch, tz=timezone.utc).isoformat()
        if reset_epoch is not None
        else None
    )
    return {
        "cost": None,
        "remaining": remaining,
        "reset_at": reset_at,
        "reset_epoch": reset_epoch,
    }


class RateLimitTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._remaining: Optional[int] = None
        self._reset_epoch: Optional[int] = None

    def wait_if_exhausted(self) -> None:
        with self._lock:
            remaining = self._remaining
            reset_epoch = self._reset_epoch
        if remaining == 0:
            self.sleep_until_reset(reset_epoch)

    def update(self, rate_limit: Optional[Dict[str, Any]]) -> None:
        if not rate_limit:
            return
        remaining = rate_limit.get("remaining")
        reset_epoch = rate_limit.get("reset_epoch")
        with self._lock:
            if isinstance(remaining, int):
                self._remaining = remaining
            if isinstance(reset_epoch, int):
                self._reset_epoch = reset_epoch

    def sleep_until_reset(self, reset_epoch: Optional[int]) -> None:
        now = int(time.time())
        reset_in = max((reset_epoch or now) - now, 0) + 1
        if reset_in > 0:
            print(f"Rate limit exhausted; sleeping {reset_in} seconds...", file=sys.stderr)
            time.sleep(reset_in)


def maybe_sleep_for_rate_limit(response: requests.Response, tracker: RateLimitTracker) -> None:
    header_rate_limit = rate_limit_from_headers(response.headers)
    tracker.update(header_rate_limit)
    if header_rate_limit["remaining"] == 0:
        tracker.sleep_until_reset(header_rate_limit["reset_epoch"])


def backoff_sleep(attempt: int, reason: str) -> None:
    delay = min(60, attempt * attempt)
    print(f"{reason}; sleeping {delay} seconds before retry {attempt}/{MAX_RETRIES}.", file=sys.stderr)
    time.sleep(delay)


class JsonlWriter:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = path.open("a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            self._handle.close()


def progress_output_path(output_path: Path, explicit_path: Optional[str]) -> Path:
    if explicit_path:
        return Path(explicit_path).expanduser()
    suffix = "".join(output_path.suffixes)
    if not suffix:
        return output_path.with_name(f"{output_path.name}_progress.jsonl")
    base_name = output_path.name[: -len(suffix)]
    return output_path.with_name(f"{base_name}_progress.jsonl")


def load_progress_records(path: Path) -> Dict[str, Dict[str, Any]]:
    records: Dict[str, Dict[str, Any]] = {}
    if not path.exists():
        return records
    with path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                print(f"Skipping invalid progress JSON on line {line_no}: {path}", file=sys.stderr)
                continue
            input_key = record.get("input_key")
            if isinstance(input_key, str) and input_key:
                records[input_key] = record
    return records


def is_completed_progress_record(record: Dict[str, Any]) -> bool:
    rejection = record.get("rejection") or {}
    return record.get("status") == "accepted" or rejection.get("reason") != "api_error"


def metadata_to_dict(metadata: RepoMetadata) -> Dict[str, Any]:
    return {
        "canonical_slug": metadata.canonical_slug,
        "url": metadata.url,
        "is_archived": metadata.is_archived,
        "is_disabled": metadata.is_disabled,
        "is_fork": metadata.is_fork,
        "stars": metadata.stars,
        "pushed_at": metadata.pushed_at,
        "language": metadata.language,
        "license_spdx": metadata.license_spdx,
        "license_name": metadata.license_name,
    }


def metadata_from_record(repo: RepoInput, record: Dict[str, Any]) -> Optional[RepoMetadata]:
    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        return None
    return RepoMetadata(
        input_repo=repo,
        canonical_slug=str(metadata.get("canonical_slug") or record.get("canonical_slug") or repo.slug),
        url=str(metadata.get("url") or ""),
        is_archived=bool(metadata.get("is_archived")),
        is_disabled=bool(metadata.get("is_disabled")),
        is_fork=bool(metadata.get("is_fork")),
        stars=int(metadata.get("stars") or 0),
        pushed_at=metadata.get("pushed_at"),
        language=metadata.get("language"),
        license_spdx=metadata.get("license_spdx"),
        license_name=metadata.get("license_name"),
    )


def processed_record(
    repo: RepoInput,
    *,
    status: str,
    metadata: Optional[RepoMetadata],
    rejection: Optional[Rejection],
    rate_limit: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "input_key": repo.key,
        "input_repo": repo.slug,
        "original": repo.original,
        "line_number": repo.line_number,
        "status": status,
        "canonical_slug": metadata.canonical_slug if metadata else repo.slug,
        "metadata": metadata_to_dict(metadata) if metadata else None,
        "rejection": (
            {
                "reason": rejection.reason,
                "line_number": rejection.line_number,
                "repo": rejection.repo,
                "detail": rejection.detail,
            }
            if rejection
            else None
        ),
        "rate_limit": rate_limit,
        "processed_at": datetime.now(timezone.utc).isoformat(),
    }


def process_repository(
    repo: RepoInput,
    *,
    token: str,
    tracker: RateLimitTracker,
    license_policy: str,
    allowed_spdx: Set[str],
    denied_spdx: Set[str],
    allow_missing_license: bool,
    allow_archived: bool,
    allow_disabled: bool,
) -> Dict[str, Any]:
    result = request_repo_metadata(token, repo, tracker)
    if result.rejection is not None:
        return processed_record(
            repo,
            status="rejected",
            metadata=None,
            rejection=result.rejection,
            rate_limit=result.rate_limit,
        )
    if result.metadata is None:
        rejection = Rejection(
            reason="api_error",
            line_number=repo.line_number,
            repo=repo.slug,
            detail="GitHub response did not include repository metadata",
        )
        return processed_record(
            repo,
            status="rejected",
            metadata=None,
            rejection=rejection,
            rate_limit=result.rate_limit,
        )

    rejection = evaluate_repo(
        result.metadata,
        license_policy=license_policy,
        allowed_spdx=allowed_spdx,
        denied_spdx=denied_spdx,
        allow_missing_license=allow_missing_license,
        allow_archived=allow_archived,
        allow_disabled=allow_disabled,
    )
    return processed_record(
        repo,
        status="rejected" if rejection else "accepted",
        metadata=result.metadata,
        rejection=rejection,
        rate_limit=result.rate_limit,
    )


def request_repo_metadata(token: str, repo: RepoInput, tracker: RateLimitTracker) -> QueryResult:
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    variables = {"owner": repo.owner, "name": repo.name}

    for attempt in range(1, MAX_RETRIES + 1):
        tracker.wait_if_exhausted()
        try:
            response = requests.post(
                GRAPHQL_ENDPOINT,
                json={"query": REPO_QUERY, "variables": variables},
                headers=headers,
                timeout=30,
            )
            header_rate_limit = rate_limit_from_headers(response.headers)
            tracker.update(header_rate_limit)
            if response.status_code >= 500:
                backoff_sleep(attempt, f"GitHub HTTP {response.status_code} for {repo.slug}")
                continue
            if response.status_code == 403 and "rate limit" in response.text.lower():
                maybe_sleep_for_rate_limit(response, tracker)
                if header_rate_limit["remaining"] != 0:
                    backoff_sleep(attempt, f"GitHub rate-limit response for {repo.slug}")
                continue
            response.raise_for_status()
        except requests.RequestException as exc:
            if attempt == MAX_RETRIES:
                return QueryResult(
                    metadata=None,
                    rejection=Rejection(
                        reason="api_error",
                        line_number=repo.line_number,
                        repo=repo.slug,
                        detail=f"{exc.__class__.__name__}: {exc}",
                    ),
                    rate_limit=None,
                )
            backoff_sleep(attempt, f"{exc.__class__.__name__} for {repo.slug}")
            continue

        payload = response.json()
        payload_rate_limit = rate_limit_from_payload(payload) or header_rate_limit
        tracker.update(payload_rate_limit)
        if "errors" in payload:
            errors = payload["errors"]
            if any(err.get("type") == "NOT_FOUND" for err in errors):
                return QueryResult(
                    metadata=None,
                    rejection=Rejection(
                        reason="not_found",
                        line_number=repo.line_number,
                        repo=repo.slug,
                        detail="repository not found or inaccessible",
                    ),
                    rate_limit=payload_rate_limit,
                )
            error_messages = " | ".join(err.get("message", "Unknown error") for err in errors)
            if "rate limit" in error_messages.lower() or "something went wrong" in error_messages.lower():
                if payload_rate_limit and payload_rate_limit.get("remaining") == 0:
                    tracker.sleep_until_reset(payload_rate_limit.get("reset_epoch"))
                else:
                    backoff_sleep(attempt, f"GitHub GraphQL transient error for {repo.slug}: {error_messages}")
                continue
            return QueryResult(
                metadata=None,
                rejection=Rejection(
                    reason="api_error",
                    line_number=repo.line_number,
                    repo=repo.slug,
                    detail=error_messages,
                ),
                rate_limit=payload_rate_limit,
            )

        repository = payload.get("data", {}).get("repository")
        if repository is None:
            return QueryResult(
                metadata=None,
                rejection=Rejection(
                    reason="not_found",
                    line_number=repo.line_number,
                    repo=repo.slug,
                    detail="repository not found or inaccessible",
                ),
                rate_limit=payload_rate_limit,
            )

        license_info = repository.get("licenseInfo") or {}
        language = repository.get("primaryLanguage") or {}
        return QueryResult(
            metadata=RepoMetadata(
                input_repo=repo,
                canonical_slug=repository["nameWithOwner"],
                url=repository["url"],
                is_archived=bool(repository["isArchived"]),
                is_disabled=bool(repository["isDisabled"]),
                is_fork=bool(repository["isFork"]),
                stars=int(repository["stargazerCount"]),
                pushed_at=repository.get("pushedAt"),
                language=language.get("name"),
                license_spdx=license_info.get("spdxId"),
                license_name=license_info.get("name"),
            ),
            rejection=None,
            rate_limit=payload_rate_limit,
        )

    return QueryResult(
        metadata=None,
        rejection=Rejection(
            reason="api_error",
            line_number=repo.line_number,
            repo=repo.slug,
            detail="exceeded retries while calling the GitHub GraphQL API",
        ),
        rate_limit=None,
    )


def evaluate_repo(
    metadata: RepoMetadata,
    *,
    license_policy: str,
    allowed_spdx: Set[str],
    denied_spdx: Set[str],
    allow_missing_license: bool,
    allow_archived: bool,
    allow_disabled: bool,
) -> Optional[Rejection]:
    if metadata.is_archived and not allow_archived:
        return Rejection(
            reason="archived",
            line_number=metadata.input_repo.line_number,
            repo=metadata.canonical_slug,
            detail="repository is archived",
        )
    if metadata.is_disabled and not allow_disabled:
        return Rejection(
            reason="disabled",
            line_number=metadata.input_repo.line_number,
            repo=metadata.canonical_slug,
            detail="repository is disabled",
        )

    spdx = metadata.license_spdx
    if not spdx or spdx == "NOASSERTION":
        if allow_missing_license:
            return None
        return Rejection(
            reason="missing_or_unknown_license",
            line_number=metadata.input_repo.line_number,
            repo=metadata.canonical_slug,
            detail=f"license is {spdx or 'missing'}",
        )

    if spdx in denied_spdx:
        return Rejection(
            reason="forbidden_license",
            line_number=metadata.input_repo.line_number,
            repo=metadata.canonical_slug,
            detail=f"SPDX license {spdx} is denied",
        )

    if license_policy == "permissive-only" and spdx not in allowed_spdx:
        return Rejection(
            reason="not_allowlisted_license",
            line_number=metadata.input_repo.line_number,
            repo=metadata.canonical_slug,
            detail=f"SPDX license {spdx} is not in the allowlist",
        )

    return None


def rejected_output_path(output_path: Path, explicit_path: Optional[str]) -> Path:
    if explicit_path:
        return Path(explicit_path).expanduser()
    suffix = "".join(output_path.suffixes)
    if not suffix:
        return output_path.with_name(f"{output_path.name}_rejected.jsonl")
    base_name = output_path.name[: -len(suffix)]
    return output_path.with_name(f"{base_name}_rejected.jsonl")


def write_rejections(path: Path, rejections: Iterable[Rejection]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for rejection in rejections:
            handle.write(
                json.dumps(
                    {
                        "reason": rejection.reason,
                        "line_number": rejection.line_number,
                        "repo": rejection.repo,
                        "detail": rejection.detail,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )


def write_accepted(path: Path, repos: Sequence[RepoInput], records: Dict[str, Dict[str, Any]]) -> int:
    written = 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for repo in repos:
            record = records.get(repo.key)
            if not record or record.get("status") != "accepted":
                continue
            handle.write(f"{record.get('canonical_slug') or repo.slug}\n")
            written += 1
    return written


def rejection_from_record(record: Dict[str, Any]) -> Optional[Rejection]:
    rejection = record.get("rejection")
    if not isinstance(rejection, dict):
        return None
    return Rejection(
        reason=str(rejection.get("reason") or "rejected"),
        line_number=rejection.get("line_number"),
        repo=rejection.get("repo") or record.get("canonical_slug") or record.get("input_repo"),
        detail=str(rejection.get("detail") or ""),
    )


def collect_rejections(
    static_rejections: Sequence[Rejection],
    repos: Sequence[RepoInput],
    records: Dict[str, Dict[str, Any]],
) -> List[Rejection]:
    rejections = list(static_rejections)
    for repo in repos:
        record = records.get(repo.key)
        if not record or record.get("status") != "rejected":
            continue
        rejection = rejection_from_record(record)
        if rejection is not None:
            rejections.append(rejection)
    return rejections


def main() -> None:
    args = parse_args()
    input_path = Path(args.repos_file).expanduser()
    output_path = Path(args.output).expanduser()
    progress_path = progress_output_path(output_path, args.progress_jsonl)
    if not input_path.exists():
        raise SystemExit(f"Input file does not exist: {input_path}")
    if args.workers < 1:
        raise SystemExit("--workers must be at least 1.")

    token = load_token(args.token_env)
    allowed_spdx = set(DEFAULT_ALLOWED_SPDX)
    denied_spdx = set(DEFAULT_DENIED_SPDX)
    allowed_spdx.update(args.allow_spdx)
    denied_spdx.update(args.deny_spdx)

    repos, rejections = load_and_deduplicate_repositories(input_path)
    progress_records = load_progress_records(progress_path)
    records: Dict[str, Dict[str, Any]] = {}
    repos_to_process: List[RepoInput] = []

    for repo in repos:
        existing = progress_records.get(repo.key)
        if existing and is_completed_progress_record(existing):
            metadata = metadata_from_record(repo, existing)
            if metadata is not None:
                rejection = evaluate_repo(
                    metadata,
                    license_policy=args.license_policy,
                    allowed_spdx=allowed_spdx,
                    denied_spdx=denied_spdx,
                    allow_missing_license=args.allow_missing_license,
                    allow_archived=args.allow_archived,
                    allow_disabled=args.allow_disabled,
                )
                records[repo.key] = processed_record(
                    repo,
                    status="rejected" if rejection else "accepted",
                    metadata=metadata,
                    rejection=rejection,
                    rate_limit=existing.get("rate_limit"),
                )
            else:
                records[repo.key] = existing
            continue
        repos_to_process.append(repo)

    if records:
        print(f"Reusing {len(records)} repositories from {progress_path}.", file=sys.stderr)
    if repos_to_process:
        print(
            f"Processing {len(repos_to_process)} repositories with {args.workers} workers.",
            file=sys.stderr,
        )

    tracker = RateLimitTracker()
    writer = JsonlWriter(progress_path)
    try:
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {
                executor.submit(
                    process_repository,
                    repo,
                    token=token,
                    tracker=tracker,
                    license_policy=args.license_policy,
                    allowed_spdx=allowed_spdx,
                    denied_spdx=denied_spdx,
                    allow_missing_license=args.allow_missing_license,
                    allow_archived=args.allow_archived,
                    allow_disabled=args.allow_disabled,
                ): repo
                for repo in repos_to_process
            }

            completed = 0
            for future in as_completed(futures):
                repo = futures[future]
                completed += 1
                try:
                    record = future.result()
                except Exception as exc:  # keep the batch moving after unexpected per-repo failures
                    rejection = Rejection(
                        reason="api_error",
                        line_number=repo.line_number,
                        repo=repo.slug,
                        detail=f"{exc.__class__.__name__}: {exc}",
                    )
                    record = processed_record(
                        repo,
                        status="rejected",
                        metadata=None,
                        rejection=rejection,
                        rate_limit=None,
                    )

                writer.write(record)
                records[repo.key] = record
                rate_limit = record.get("rate_limit") or {}
                remaining = rate_limit.get("remaining")
                reset_at = rate_limit.get("reset_at")
                credits = (
                    f"credits remaining: {remaining}, reset: {reset_at}"
                    if remaining is not None
                    else "credits remaining: unknown"
                )
                print(
                    f"[{completed}/{len(repos_to_process)}] {repo.slug}: {record.get('status')} ({credits})",
                    file=sys.stderr,
                )
    finally:
        writer.close()

    rejected_path = rejected_output_path(output_path, args.rejected_jsonl)
    accepted_count = write_accepted(output_path, repos, records)
    all_rejections = collect_rejections(rejections, repos, records)
    write_rejections(rejected_path, all_rejections)

    print(
        "Finished. "
        f"Input unique repositories: {len(repos)}. "
        f"Accepted: {accepted_count}. "
        f"Rejected: {len(all_rejections)}. "
        f"Output: {output_path}. "
        f"Rejected report: {rejected_path}. "
        f"Progress: {progress_path}."
    )


if __name__ == "__main__":
    main()
