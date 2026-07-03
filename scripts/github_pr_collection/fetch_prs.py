#!/usr/bin/env python3
"""
Pull request collector for GitHub repositories.

Reads repositories from a text file, fetches pull requests that were created
and merged inside a provided date window, and saves the enriched results to
a crash-safe JSONL progress log and an optional final JSONL copy.

The script mirrors the logic from `github_prs_oct2025.ipynb` and augments it
with CLI flags, rate-limit handling, and crash-safe persistence.

Dependencies:
- `requests`
- `unidiff` (optional but required for splitting test patches)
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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import requests

try:
    from unidiff import PatchSet  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    PatchSet = None


GITHUB_API_URL = "https://api.github.com/graphql"
REST_PULL_URL = "https://api.github.com/repos/{owner}/{name}/pulls/{number}"
DEFAULT_PROGRESS_FILE = "pr_progress.jsonl"
DEFAULT_FAILS_FILE = "fails.txt"


REPO_PRS_QUERY = """
query ($owner: String!, $name: String!, $pageSize: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(
      states: MERGED
      orderBy: { field: CREATED_AT, direction: DESC }
      first: $pageSize
      after: $cursor
    ) {
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        number
        title
        url
        createdAt
        mergedAt
        baseRefOid
        headRefOid
        headRefName
        author {
          login
        }
        body
        mergeCommit {
          oid
        }
        closingIssuesReferences(first: 20) {
          nodes {
            number
            title
            url
            body
            closedAt
            state
          }
        }
      }
    }
  }
}
"""

TEST_PATH_PATTERN = re.compile(r"(?i)(test(?:ing|s)?|e2e|(?:^|/)(?:t|xt)/|\.t$)")
DIFF_GIT_PATTERN = re.compile(r"^diff --git a/(.*?) b/(.*?)$")
KNOWN_BOT_LOGINS = {
    "dependabot[bot]",
    "renovate[bot]",
    "github-actions[bot]",
    "pre-commit-ci[bot]",
    "snyk-bot",
    "greenkeeper[bot]",
    "codecov[bot]",
}
DEPENDENCY_PR_PATTERN = re.compile(
    r"(?i)"
    r"(\b(?:dependabot|renovate|greenkeeper|snyk)\b|"
    r"\b(?:chore|build|ci)\(deps?\)|"
    r"\b(?:bump|update|upgrade)\b.{0,80}\b(?:dependenc(?:y|ies)|deps?|packages?|npm|pip|cargo|maven|gradle|gomod|go modules|crates?)\b|"
    r"\b(?:dependenc(?:y|ies)|deps?)\b.{0,50}\b(?:bump|update|upgrade)\b)"
)


@dataclass
class RateLimitStatus:
    remaining: int
    reset_epoch: Optional[int]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Collect pull requests created and merged in a time range."
    )
    parser.add_argument(
        "--repos-file",
        required=True,
        help="Path to a text file containing repository slugs (owner/name), one per line.",
    )
    parser.add_argument(
        "--start-date",
        required=True,
        help="Start date (inclusive) in YYYY-MM-DD format.",
    )
    parser.add_argument(
        "--end-date",
        required=True,
        help="End date (inclusive) in YYYY-MM-DD format.",
    )
    parser.add_argument(
        "--progress-jsonl",
        default=DEFAULT_PROGRESS_FILE,
        help=f"Path to the JSONL file for incremental progress (default: {DEFAULT_PROGRESS_FILE}).",
    )
    parser.add_argument(
        "--output-jsonl",
        "--output-json",
        dest="output_jsonl",
        help=(
            "Optional path to copy the final progress JSONL after processing. "
            "If omitted, only --progress-jsonl is written."
        ),
    )
    parser.add_argument(
        "--fails-file",
        default=DEFAULT_FAILS_FILE,
        help=f"Path to append repositories that failed during processing (default: {DEFAULT_FAILS_FILE}).",
    )
    parser.add_argument(
        "--per-page",
        type=int,
        default=100,
        help="Number of pull requests to request per GraphQL page (default: 100, max: 100).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=5,
        help="Number of repositories to process concurrently (default: 5).",
    )
    parser.add_argument(
        "--token-env",
        default="GITHUB_TOKEN",
        help="Environment variable that holds the GitHub token (default: GITHUB_TOKEN).",
    )
    parser.add_argument(
        "--done-repos-file",
        help=(
            "Path to a checkpoint file containing repositories already fully processed. "
            "Defaults to '<progress-jsonl>.repos_done'."
        ),
    )
    parser.add_argument(
        "--repo-status-jsonl",
        help=(
            "Path to append per-repository completion status, including zero-row repos. "
            "Defaults to '<progress-jsonl>.repo_status.jsonl'."
        ),
    )
    parser.add_argument(
        "--include-bots",
        action="store_true",
        help="Include PRs authored by bot accounts. By default they are skipped before diff download.",
    )
    parser.add_argument(
        "--include-dependency-prs",
        action="store_true",
        help=(
            "Include dependency-update PRs from tools such as Dependabot/Renovate. "
            "By default they are skipped before diff download."
        ),
    )
    parser.add_argument(
        "--skip-diff-http-status",
        dest="skip_diff_http_statuses",
        action="append",
        type=int,
        default=[],
        help=(
            "HTTP status to treat as an unavailable PR diff and skip. "
            "HTTP 406 is always skipped. Can be passed multiple times."
        ),
    )
    return parser.parse_args()


def load_token(env_var: str) -> str:
    token = os.environ.get(env_var)
    if not token:
        raise RuntimeError(
            f"Set the {env_var} environment variable to a GitHub personal access token."
        )
    return token


def load_repositories(path: str) -> List[Tuple[str, str]]:
    repos: List[Tuple[str, str]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            slug = stripped.split()[0]  # allow columns like "<repo>\tstars..."
            if "/" not in slug:
                raise ValueError(f"Repository slug '{slug}' must be in owner/name form.")
            owner, name = slug.split("/", 1)
            repos.append((owner.strip(), name.strip()))

    if not repos:
        raise ValueError(f"No repositories found in {path}.")
    return repos


def iter_jsonl_records(path: Path) -> List[Dict]:
    records: List[Dict] = []
    if not path.exists():
        return records
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                records.append(json.loads(stripped))
            except json.JSONDecodeError:
                print(
                    f"Warning: could not parse progress JSON on line {line_no} of {path}",
                    file=sys.stderr,
                )
    return records


def write_jsonl_records(path: Path, records: List[Dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")


def export_progress_jsonl(progress_path: Path, output_path: Path) -> int:
    records = iter_jsonl_records(progress_path)
    write_jsonl_records(output_path, records)
    return len(records)


def default_done_repos_path(progress_path: Path) -> Path:
    return progress_path.with_name(f"{progress_path.name}.repos_done")


def default_repo_status_path(progress_path: Path) -> Path:
    return progress_path.with_name(f"{progress_path.name}.repo_status.jsonl")


def ensure_iso_date(value: str) -> str:
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:  # pragma: no cover - simple validation
        raise ValueError(f"Invalid date '{value}': {exc}") from exc
    return value


def parse_timestamp(value: str) -> datetime:
    adjusted = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(adjusted)


def timestamp_in_range(
    timestamp: str, start: datetime, end_exclusive: datetime
) -> bool:
    dt = parse_timestamp(timestamp)
    return start <= dt < end_exclusive


def compute_rate_limit(headers: Dict[str, str]) -> RateLimitStatus:
    remaining = headers.get("X-RateLimit-Remaining")
    reset = headers.get("X-RateLimit-Reset")
    return RateLimitStatus(
        remaining=int(remaining) if remaining is not None else -1,
        reset_epoch=int(reset) if reset is not None else None,
    )


def maybe_sleep_for_rate_limit(response: requests.Response) -> None:
    status = compute_rate_limit(response.headers)
    if status.remaining == 0 and response.status_code == 403:
        now = int(time.time())
        reset_in = max((status.reset_epoch or now) - now, 0) + 1
        print(f"Rate limit reached; sleeping {reset_in} seconds...", file=sys.stderr)
        time.sleep(reset_in)


def sleep_for_graphql_rate_limit(status: RateLimitStatus) -> None:
    now = int(time.time())
    if status.reset_epoch is None:
        reset_in = 300
    else:
        reset_in = max(status.reset_epoch - now, 0) + 1
    print(
        f"GraphQL rate limit reached; sleeping {reset_in} seconds...",
        file=sys.stderr,
    )
    time.sleep(reset_in)


def is_graphql_rate_limit_error(errors: List[Dict]) -> bool:
    return any(
        err.get("type") == "RATE_LIMIT" or err.get("code") == "graphql_rate_limit"
        for err in errors
    )


def request_with_rate_limit(
    session: requests.Session,
    method: str,
    url: str,
    *,
    headers: Dict[str, str],
    json_payload: Optional[Dict] = None,
    params: Optional[Dict] = None,
    timeout: int = 30,
) -> requests.Response:
    while True:
        response = session.request(
            method,
            url,
            headers=headers,
            json=json_payload,
            params=params,
            timeout=timeout,
        )
        if response.status_code == 403 and "rate limit" in response.text.lower():
            maybe_sleep_for_rate_limit(response)
            continue
        response.raise_for_status()
        maybe_sleep_for_rate_limit(response)
        return response


def run_graphql(
    session: requests.Session,
    headers: Dict[str, str],
    query: str,
    variables: Dict,
) -> Tuple[Optional[Dict], RateLimitStatus]:
    while True:
        response = request_with_rate_limit(
            session,
            "POST",
            GITHUB_API_URL,
            headers=headers,
            json_payload={"query": query, "variables": variables},
        )
        payload = response.json()
        status = compute_rate_limit(response.headers)

        if "errors" in payload:
            errors = payload["errors"]
            if is_graphql_rate_limit_error(errors):
                sleep_for_graphql_rate_limit(status)
                continue
            # Skip NOT_FOUND errors (repository doesn't exist or is inaccessible)
            if any(err.get("type") == "NOT_FOUND" for err in errors):
                print(
                    f"Repository not found or inaccessible, skipping: {errors}",
                    file=sys.stderr,
                )
                return None, status
            raise RuntimeError(f"GraphQL errors: {errors}")

        return payload["data"], status


def fetch_pr_patch(
    session: requests.Session,
    headers: Dict[str, str],
    owner: str,
    name: str,
    number: int,
    skip_http_statuses: Set[int],
) -> Optional[str]:
    url = REST_PULL_URL.format(owner=owner, name=name, number=number)
    try:
        response = request_with_rate_limit(
            session,
            "GET",
            url,
            headers=headers,
        )
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        if status in skip_http_statuses:
            print(
                f"Skipping PR {owner}/{name}#{number}: diff unavailable (HTTP {status}).",
                file=sys.stderr,
            )
            return None
        raise
    return response.text


def is_bot_author(login: Optional[str]) -> bool:
    if not login:
        return False
    normalized = login.strip().lower()
    return (
        normalized in KNOWN_BOT_LOGINS
        or normalized.endswith("[bot]")
        or normalized.endswith("-bot")
        or normalized.endswith("_bot")
    )


def is_dependency_pr(node: Dict) -> bool:
    title = node.get("title") or ""
    body = node.get("body") or ""
    head_ref = node.get("headRefName") or ""
    combined = "\n".join([title, head_ref, body[:1000]])
    return bool(DEPENDENCY_PR_PATTERN.search(combined))


class JsonlWriter:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = path.open("a", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, record: Dict) -> None:
        with self._lock:
            self._handle.write(json.dumps(record) + "\n")
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            self._handle.close()


class ProgressCache:
    def __init__(
        self,
        seen_instances: Optional[Set[str]] = None,
        seen_repos: Optional[Set[str]] = None,
        done_repos_path: Optional[Path] = None,
    ) -> None:
        self._seen_instances: Set[str] = seen_instances or set()
        self._seen_repos: Set[str] = seen_repos or set()
        self._done_repos_path = done_repos_path
        self._lock = threading.Lock()

    @classmethod
    def from_files(cls, progress_path: Path, done_repos_path: Path) -> "ProgressCache":
        seen_instances: Set[str] = set()
        seen_repos: Set[str] = set()
        if progress_path.exists():
            with progress_path.open("r", encoding="utf-8") as handle:
                for line_no, line in enumerate(handle, 1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        payload = json.loads(stripped)
                    except json.JSONDecodeError:
                        print(
                            f"Warning: could not parse progress JSON on line {line_no} of {progress_path}",
                            file=sys.stderr,
                        )
                        continue
                    instance_id = payload.get("instance_id")
                    if instance_id:
                        seen_instances.add(str(instance_id))
        if done_repos_path.exists():
            with done_repos_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    repo_slug = line.strip()
                    if repo_slug:
                        seen_repos.add(repo_slug)
        return cls(seen_instances, seen_repos, done_repos_path)

    def has_instance(self, instance_id: str) -> bool:
        with self._lock:
            return instance_id in self._seen_instances

    def mark_instance(self, instance_id: str) -> None:
        with self._lock:
            self._seen_instances.add(instance_id)

    def has_repo(self, repo_slug: str) -> bool:
        with self._lock:
            return repo_slug in self._seen_repos

    def mark_repo(self, repo_slug: str) -> None:
        with self._lock:
            if repo_slug in self._seen_repos:
                return
            self._seen_repos.add(repo_slug)
            if self._done_repos_path is not None:
                self._done_repos_path.parent.mkdir(parents=True, exist_ok=True)
                with self._done_repos_path.open("a", encoding="utf-8") as handle:
                    handle.write(f"{repo_slug}\n")


def split_patch(diff_text: str) -> Tuple[str, str]:
    """
    Split a unified diff into code and test segments based on TEST_PATH_PATTERN.

    If `unidiff` is unavailable or parsing fails, the entire diff is returned as
    the code patch and the test patch is left empty.
    """

    def format_patch(parts: List[str]) -> str:
        patch = "".join(parts)
        if patch and not patch.endswith("\n"):
            patch += "\n"
        return patch

    if not diff_text:
        return "", ""

    if PatchSet is None:  # pragma: no cover - optional dependency path
        return split_patch_without_unidiff(diff_text)

    try:
        patch_set = PatchSet.from_string(diff_text)
    except Exception:  # pragma: no cover - parsing fallback
        return split_patch_without_unidiff(diff_text)

    code_parts: List[str] = []
    test_parts: List[str] = []
    for patched_file in patch_set:
        path = patched_file.path or ""
        target = test_parts if TEST_PATH_PATTERN.search(path) else code_parts
        target.append(str(patched_file))

    return format_patch(code_parts), format_patch(test_parts)


def split_patch_without_unidiff(diff_text: str) -> Tuple[str, str]:
    """
    Split a unified diff by file chunks without requiring the unidiff package.
    """

    code_parts: List[str] = []
    test_parts: List[str] = []
    current_lines: List[str] = []
    current_path = ""

    def flush_current_file() -> None:
        if not current_lines:
            return
        target = test_parts if TEST_PATH_PATTERN.search(current_path) else code_parts
        target.extend(current_lines)

    for line in diff_text.splitlines(keepends=True):
        match = DIFF_GIT_PATTERN.match(line.rstrip("\n"))
        if match:
            flush_current_file()
            current_lines = [line]
            current_path = match.group(2)
            continue
        current_lines.append(line)

    flush_current_file()
    return "".join(code_parts), "".join(test_parts)


def count_modified_files(diff_text: str) -> int:
    """
    Count modified files in the diff using unidiff; fall back to zero.
    """
    if not diff_text:
        return 0
    if PatchSet is None:
        return count_modified_files_without_unidiff(diff_text)
    try:
        patch_set = PatchSet.from_string(diff_text)
        modified = getattr(patch_set, "modified_files", None)
        if modified is None:
            return len([f for f in patch_set if getattr(f, "is_modified_file", True)])
        return len(list(modified))
    except Exception:
        return count_modified_files_without_unidiff(diff_text)


def count_modified_files_without_unidiff(diff_text: str) -> int:
    files: Set[str] = set()
    for line in diff_text.splitlines():
        match = DIFF_GIT_PATTERN.match(line)
        if match:
            files.add(match.group(2))
    return len(files)


def collect_pr_rows(
    session: requests.Session,
    graphql_headers: Dict[str, str],
    diff_headers: Dict[str, str],
    owner: str,
    name: str,
    start: datetime,
    end_exclusive: datetime,
    per_page: int,
    writer: JsonlWriter,
    cache: ProgressCache,
    include_bots: bool,
    include_dependency_prs: bool,
    skip_diff_http_statuses: Set[int],
) -> Tuple[List[Dict], Optional[RateLimitStatus]]:
    repo_slug = f"{owner}/{name}"

    # Skip if repository was already processed
    if cache.has_repo(repo_slug):
        return [], None

    cursor: Optional[str] = None
    rows: List[Dict] = []
    last_rate_status: Optional[RateLimitStatus] = None
    reached_earlier_prs = False

    while True:
        variables = {
            "owner": owner,
            "name": name,
            "pageSize": per_page,
            "cursor": cursor,
        }
        data, rate_status = run_graphql(session, graphql_headers, REPO_PRS_QUERY, variables)
        last_rate_status = rate_status

        # If data is None, repository was not found - return empty results
        if data is None:
            cache.mark_repo(repo_slug)
            return rows, last_rate_status

        repository = data.get("repository")
        if repository is None:
            raise RuntimeError(f"Repository {repo_slug} not found or inaccessible.")
        pr_payload = repository.get("pullRequests")
        if not pr_payload:
            break

        nodes = pr_payload.get("nodes") or []
        for node in nodes:
            if not node:
                continue

            pull_number = node.get("number")
            created_at = node.get("createdAt")
            merged_at = node.get("mergedAt")
            closing_nodes = (node.get("closingIssuesReferences") or {}).get("nodes") or []

            if pull_number is None or not created_at or not merged_at:
                continue

            created_dt = parse_timestamp(created_at)
            if created_dt < start:
                reached_earlier_prs = True
                break

            author = (node.get("author") or {}).get("login")
            if not include_bots and is_bot_author(author):
                continue

            if not include_dependency_prs and is_dependency_pr(node):
                continue

            if not closing_nodes:
                continue

            if not (
                timestamp_in_range(created_at, start, end_exclusive)
                and timestamp_in_range(merged_at, start, end_exclusive)
            ):
                continue

            issues_to_process: List[Tuple[Dict, str, str]] = []
            for issue in closing_nodes:
                if not issue:
                    continue
                issue_number = issue.get("number")
                if issue_number is None:
                    continue
                instance_id = f"{repo_slug}#{pull_number}-{issue_number}"
                if cache.has_instance(instance_id):
                    continue
                title = issue.get("title") or ""
                body = issue.get("body") or ""
                problem_statement = f"{title}\n{body}".strip() if body else title.strip()
                issues_to_process.append((issue, instance_id, problem_statement))

            if not issues_to_process:
                continue

            patch_text = fetch_pr_patch(
                session,
                diff_headers,
                owner,
                name,
                pull_number,
                skip_diff_http_statuses,
            )
            if patch_text is None:
                continue
            modified_files = count_modified_files(patch_text)
            code_patch, test_patch = split_patch(patch_text)

            pr_url = node.get("url")
            base_record = {
                "repo": repo_slug,
                "pull_number": pull_number,
                "pr_author": author,
                "pr_description": (node.get("body") or "").strip(),
                "pr_title": node.get("title"),
                "pr_url": pr_url,
                "meta": {
                    "pr_author": author,
                    "pr_url": pr_url,
                    "num_modified_files": modified_files,
                },
                "created_at": created_at,
                "base_commit": node.get("baseRefOid"),
                "patch": code_patch,
                "test_patch": test_patch,
                "version": "unknown",
            }

            for issue, instance_id, problem_statement in issues_to_process:
                record = {
                    **base_record,
                    "issue_number": issue.get("number"),
                    "problem_statement": problem_statement,
                    "instance_id": instance_id,
                }
                rows.append(record)
                writer.write(record)
                cache.mark_instance(instance_id)

        page_info = pr_payload.get("pageInfo", {})
        if reached_earlier_prs or not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")

    # Mark repository as processed even if no rows were collected
    cache.mark_repo(repo_slug)
    return rows, last_rate_status


def process_repository(
    owner: str,
    name: str,
    start: datetime,
    end_exclusive: datetime,
    per_page: int,
    graphql_headers: Dict[str, str],
    diff_headers: Dict[str, str],
    writer: JsonlWriter,
    cache: ProgressCache,
    include_bots: bool,
    include_dependency_prs: bool,
    skip_diff_http_statuses: Set[int],
) -> Tuple[str, str, List[Dict], Optional[RateLimitStatus], Optional[Exception]]:
    session = requests.Session()
    try:
        rows, rate_status = collect_pr_rows(
            session,
            graphql_headers,
            diff_headers,
            owner,
            name,
            start,
            end_exclusive,
            per_page,
            writer,
            cache,
            include_bots,
            include_dependency_prs,
            skip_diff_http_statuses,
        )
        return owner, name, rows, rate_status, None
    except requests.RequestException as exc:
        return owner, name, [], None, exc
    finally:
        session.close()


def main() -> None:
    args = parse_args()
    start_raw = ensure_iso_date(args.start_date)
    end_raw = ensure_iso_date(args.end_date)

    start_dt = datetime.strptime(start_raw, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    end_dt = datetime.strptime(end_raw, "%Y-%m-%d").replace(tzinfo=timezone.utc) + timedelta(
        days=1
    )

    token = load_token(args.token_env)
    raw_repositories = load_repositories(args.repos_file)

    progress_path = Path(args.progress_jsonl)
    done_repos_path = (
        Path(args.done_repos_file)
        if args.done_repos_file
        else default_done_repos_path(progress_path)
    )
    repo_status_path = (
        Path(args.repo_status_jsonl)
        if args.repo_status_jsonl
        else default_repo_status_path(progress_path)
    )
    progress_cache = ProgressCache.from_files(progress_path, done_repos_path)
    output_jsonl_path = (
        Path(args.output_jsonl) if args.output_jsonl else None
    )

    repositories = [
        (owner, name)
        for owner, name in raw_repositories
        if not progress_cache.has_repo(f"{owner}/{name}")
    ]
    skipped_repos = len(raw_repositories) - len(repositories)
    if skipped_repos:
        print(
            f"Skipping {skipped_repos} repositories already present in progress checkpoints.",
            file=sys.stderr,
        )
    if not repositories:
        print("No repositories left to process after filtering; exiting.", file=sys.stderr)
        if output_jsonl_path is not None:
            exported_rows = export_progress_jsonl(progress_path, output_jsonl_path)
            print(f"Wrote {exported_rows} JSONL rows to {output_jsonl_path}", file=sys.stderr)
        return

    graphql_headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    diff_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3.diff",
    }
    skip_diff_http_statuses = {406, *args.skip_diff_http_statuses}

    writer = JsonlWriter(progress_path)
    status_writer = JsonlWriter(repo_status_path)
    fails_path = Path(args.fails_file)

    completed_repos = 0
    total_added_rows = 0
    try:
        print(
            f"Processing {len(repositories)} repositories with {args.workers} workers.",
            file=sys.stderr,
        )
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = []
            for owner, name in repositories:
                futures.append(
                    executor.submit(
                        process_repository,
                        owner,
                        name,
                        start_dt,
                        end_dt,
                        args.per_page,
                        graphql_headers,
                        diff_headers,
                        writer,
                        progress_cache,
                        args.include_bots,
                        args.include_dependency_prs,
                        skip_diff_http_statuses,
                    )
                )

            for future in as_completed(futures):
                owner, name, rows, rate_status, error = future.result()
                completed_repos += 1
                if error is not None:
                    fails_path.parent.mkdir(parents=True, exist_ok=True)
                    with fails_path.open("a", encoding="utf-8") as fh:
                        fh.write(f"{owner}/{name}\t{error.__class__.__name__}: {error}\n")
                    status_writer.write(
                        {
                            "repo": f"{owner}/{name}",
                            "status": "failed",
                            "rows_collected": 0,
                            "error_type": error.__class__.__name__,
                            "error": str(error),
                            "completed_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                    print(
                        f"  Failed {owner}/{name}: {error.__class__.__name__} ({error}); continuing.",
                        file=sys.stderr,
                    )
                    continue

                total_added_rows += len(rows)
                status_writer.write(
                    {
                        "repo": f"{owner}/{name}",
                        "status": "completed",
                        "rows_collected": len(rows),
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                    }
                )

                if rows:
                    print(
                        f"Added {len(rows)} rows from {owner}/{name} "
                        f"({completed_repos}/{len(repositories)} repos done, {total_added_rows} total).",
                        file=sys.stderr,
                    )
                elif completed_repos % 25 == 0:
                    print(
                        f"Processed {completed_repos}/{len(repositories)} repositories; "
                        f"added {total_added_rows} rows so far.",
                        file=sys.stderr,
                    )

                if rate_status and 0 <= rate_status.remaining < 100:
                    reset_suffix = ""
                    if rate_status.reset_epoch:
                        reset_dt = datetime.fromtimestamp(rate_status.reset_epoch, tz=timezone.utc)
                        reset_suffix = f" reset {reset_dt.isoformat()}"
                    print(f"GraphQL credits low: {rate_status.remaining}.{reset_suffix}", file=sys.stderr)
    finally:
        writer.close()
        status_writer.close()

    print(f"Total rows collected this run: {total_added_rows}", file=sys.stderr)
    if output_jsonl_path is not None:
        exported_rows = export_progress_jsonl(progress_path, output_jsonl_path)
        print(f"Wrote {exported_rows} JSONL rows to {output_jsonl_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
