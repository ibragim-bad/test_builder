#!/usr/bin/env python3
"""
Fetch repositories by language, star threshold, and recent activity.

The script queries the GitHub GraphQL API with pagination and stores the
matching repositories in `<language>_repos_<stars>_stars.txt` by default.

Usage example:
    export GITHUB_TOKEN=<your-github-token>
    python fetch_repos.py --language Fortran
"""

from __future__ import annotations

import argparse
import os
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, List, Optional

import requests

GRAPHQL_ENDPOINT = "https://api.github.com/graphql"
DEFAULT_STARS = 100
DEFAULT_DAYS_BACK = 30
MAX_RETRIES = 5


QUERY = """
query ($query: String!, $pageSize: Int!, $cursor: String) {
  search(query: $query, type: REPOSITORY, first: $pageSize, after: $cursor) {
    pageInfo {
      hasNextPage
      endCursor
    }
    nodes {
      ... on Repository {
        nameWithOwner
        stargazerCount
        pushedAt
        url
        primaryLanguage {
          name
        }
      }
    }
  }
}
"""


@dataclass
class Repository:
    name: str
    stars: int
    pushed_at: str
    url: str
    language: Optional[str]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fetch repositories that match language, star, and activity filters."
    )
    parser.add_argument(
        "--token-env",
        default="GITHUB_TOKEN",
        help="Environment variable that stores the GitHub access token (default: GITHUB_TOKEN).",
    )
    parser.add_argument(
        "--language",
        required=True,
        help="Programming language to filter for (example: Fortran).",
    )
    parser.add_argument(
        "--min-stars",
        type=int,
        default=DEFAULT_STARS,
        help=f"Minimum stargazer count (default: {DEFAULT_STARS}).",
    )
    parser.add_argument(
        "--days-back",
        type=int,
        default=DEFAULT_DAYS_BACK,
        help=(
            "Require activity within the last N days when --pushed-since is not set "
            f"(default: {DEFAULT_DAYS_BACK})."
        ),
    )
    parser.add_argument(
        "--pushed-since",
        help="Require repository activity on or after this date (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--pushed-before",
        help="Require repository activity before this date (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--created-after",
        help="Only include repositories created after this date (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--page-size",
        type=int,
        default=100,
        help="GraphQL page size (max 100, default: 100).",
    )
    parser.add_argument(
        "--output",
        help="Where to write the repo list (default derived from language + min stars).",
    )
    args = parser.parse_args()
    for option in ("created_after", "pushed_since", "pushed_before"):
        value = getattr(args, option)
        if not value:
            continue
        try:
            datetime.strptime(value, "%Y-%m-%d")
        except ValueError as exc:
            raise SystemExit(f"--{option.replace('_', '-')} must be in YYYY-MM-DD format.") from exc
    if args.pushed_since and args.pushed_before and args.pushed_since >= args.pushed_before:
        raise SystemExit("--pushed-since must be earlier than --pushed-before.")
    return args


def load_token(env_var: str) -> str:
    token = os.environ.get(env_var)
    if not token:
        raise RuntimeError(
            f"Set the {env_var} environment variable with a GitHub personal access token."
        )
    return token


def build_search_query(
    language: str,
    min_stars: int,
    days_back: int,
    created_after: Optional[str],
    pushed_since: Optional[str] = None,
    pushed_before: Optional[str] = None,
) -> str:
    cutoff_str = pushed_since
    if cutoff_str is None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days_back)
        cutoff_str = cutoff.strftime("%Y-%m-%d")
    # "push" activity covers commits, releases, merges, etc.
    created_filter = f" created:>{created_after}" if created_after else ""
    if pushed_before:
        # GitHub repository search accepts one pushed qualifier. Multiple
        # relational pushed qualifiers are not combined as an intersection, so
        # express the exclusive upper bound as a single inclusive date range.
        end_date = datetime.strptime(pushed_before, "%Y-%m-%d") - timedelta(days=1)
        pushed_filter = f"pushed:{cutoff_str}..{end_date.strftime('%Y-%m-%d')}"
    else:
        pushed_filter = f"pushed:>={cutoff_str}"
    return (
        f"language:{language} stars:>={min_stars} {pushed_filter}{created_filter} "
        "sort:stars-desc"
    )


def request_with_retry(
    token: str, search_query: str, page_size: int, cursor: Optional[str]
) -> dict:
    variables = {
        "query": search_query,
        "pageSize": page_size,
        "cursor": cursor,
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    for attempt in range(1, MAX_RETRIES + 1):
        response = requests.post(
            GRAPHQL_ENDPOINT, json={"query": QUERY, "variables": variables}, headers=headers, timeout=30
        )
        if response.status_code >= 500:
            time.sleep(attempt)
            continue
        response.raise_for_status()
        payload = response.json()
        if "errors" in payload:
            # Retry on secondary rate-limit or flaky errors, else fail fast.
            error_messages = " | ".join(err.get("message", "Unknown error") for err in payload["errors"])
            if "Something went wrong" in error_messages or "rate limit" in error_messages.lower():
                time.sleep(attempt)
                continue
            raise RuntimeError(f"GitHub GraphQL error: {error_messages}")
        return payload["data"]["search"]

    raise RuntimeError("Exceeded retries while calling the GitHub GraphQL API.")


def fetch_repositories(token: str, search_query: str, page_size: int) -> List[Repository]:
    results: List[Repository] = []
    cursor: Optional[str] = None

    while True:
        search_data = request_with_retry(token, search_query, page_size, cursor)
        for node in search_data["nodes"]:
            repo = Repository(
                name=node["nameWithOwner"],
                stars=node["stargazerCount"],
                pushed_at=node["pushedAt"],
                url=node["url"],
                language=(node["primaryLanguage"]["name"] if node.get("primaryLanguage") else None),
            )
            results.append(repo)

        if not search_data["pageInfo"]["hasNextPage"]:
            break
        cursor = search_data["pageInfo"]["endCursor"]
    return results


def write_output(path: str, repos: Iterable[Repository]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        for repo in repos:
            line = f"{repo.name}\t{repo.stars}\t{repo.pushed_at}\t{repo.url}\n"
            handle.write(line)


def main() -> None:
    args = parse_args()
    token = load_token(args.token_env)
    search_query = build_search_query(
        args.language,
        args.min_stars,
        args.days_back,
        args.created_after,
        args.pushed_since,
        args.pushed_before,
    )
    repos = fetch_repositories(token, search_query, args.page_size)
    output_path = args.output or f"{args.language.lower().replace(' ', '_')}_repos_{args.min_stars}_stars.txt"
    write_output(output_path, repos)
    print(f"Wrote {len(repos)} repositories to {output_path}")


if __name__ == "__main__":
    main()
