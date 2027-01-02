#!/usr/bin/env python3
"""Prepare reviewable Wiki pages from canonical repository docs; never publish."""
import argparse
from pathlib import Path, PurePosixPath
import re
from urllib.parse import quote

REPO = "https://github.com/AlexRosbach/LanLens"
PAGES = {
    "rest-api.md": "REST-API",
    "rest-api-reference.md": "REST-API-Reference",
    "n8n-examples.md": "n8n-Examples",
    "software-inventory.md": "Applications-Inventory",
    "custom-dashboards.md": "Custom-Dashboards",
    "certificates.md": "Certificates",
    "device-type-estimate.md": "Device-Type-Estimates",
    "traffic-analysis.md": "Traffic-Analysis",
    "ai-analysis.md": "AI-Analysis",
}
LABELS = {
    "REST-API": "REST API and integration tokens",
    "REST-API-Reference": "REST API call reference and JSON responses",
    "n8n-Examples": "n8n examples and workflow downloads",
    "Applications-Inventory": "Applications and i-doit catalog",
    "Custom-Dashboards": "Custom Dashboards",
    "Certificates": "Certificates and cryptographic inventory",
    "Device-Type-Estimates": "Device type estimates",
    "Traffic-Analysis": "Traffic analysis",
    "AI-Analysis": "AI analysis",
}


def convert_links(text, ref):
    def replace(match):
        target = match.group(2)
        if ":" in target or target.startswith(("#", "/")):
            return match.group(0)
        path, marker, anchor = target.partition("#")
        if path in PAGES:
            url = PAGES[path] + (marker + anchor if marker else "")
        else:
            repo_path = str(PurePosixPath("docs") / path)
            if repo_path.startswith("docs/../"):
                repo_path = repo_path[len("docs/../"):]
            # Workflow links download JSON directly; other files stay readable.
            if path.endswith(".json") or match.group(1).startswith("!"):
                url = f"https://raw.githubusercontent.com/AlexRosbach/LanLens/{quote(ref, safe='/')}/{repo_path}"
            else:
                url = f"{REPO}/blob/{quote(ref, safe='/')}/{repo_path}"
            url += marker + anchor if marker else ""
        return match.group(1) + url + match.group(3)
    return re.sub(r"(!?\[[^\]]*\]\()([^\s)]+)(\))", replace, text)


def update_navigation(text):
    additions = [f"- [{LABELS[page]}]({page})" for page in PAGES.values()
                 if f"]({page})" not in text]
    if not additions:
        return text
    section = "\n## API and inventory guides\n\n" + "\n".join(additions) + "\n"
    return text.rstrip() + "\n" + section


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wiki-dir", required=True, type=Path)
    parser.add_argument("--ref", required=True, help="Published commit SHA or branch used for repository/download links")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", args.ref):
        parser.error("ref must be a Git commit or branch name")
    missing = [str(root / "docs" / name) for name in PAGES if not (root / "docs" / name).is_file()]
    if missing:
        parser.error("Source documentation missing: " + ", ".join(missing))
    args.wiki_dir.mkdir(parents=True, exist_ok=True)
    for source, page in PAGES.items():
        body = convert_links((root / "docs" / source).read_text(), args.ref)
        lines = body.splitlines()
        notice = (f"Documentation for the 1.8.1 development build. "
                  f"[Source]({REPO}/blob/{quote(args.ref, safe='/')}/docs/{source}).")
        lines[1:1] = ["", notice]
        (args.wiki_dir / f"{page}.md").write_text("\n".join(lines) + "\n")
    for page in ("Home.md", "_Sidebar.md"):
        path = args.wiki_dir / page
        content = path.read_text() if path.exists() else "# LanLens Wiki\n"
        path.write_text(update_navigation(content))
    print(f"Prepared {len(PAGES)} pages and navigation in {args.wiki_dir}; no remote changes made.")


if __name__ == "__main__":
    main()
