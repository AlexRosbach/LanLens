# Publishing the API Wiki pages

The repository's Markdown guides are the canonical, PR-reviewed source. Prepare
the corresponding Wiki pages from a published commit so workflow download links
refer to the exact documented implementation:

```bash
git clone https://github.com/AlexRosbach/LanLens.wiki.git ../LanLens-wiki
python3 scripts/prepare-wiki.py --wiki-dir ../LanLens-wiki --ref "$(git rev-parse HEAD)"
git -C ../LanLens-wiki diff
git -C ../LanLens-wiki add REST-API.md REST-API-Reference.md n8n-Examples.md Applications-Inventory.md Custom-Dashboards.md Home.md _Sidebar.md
git -C ../LanLens-wiki commit -m 'Document managed REST API and i-doit application catalog'
git -C ../LanLens-wiki push origin master
```

Use the existing Wiki checkout instead of cloning again when one is already
available. Publishing requires an authenticated GitHub account with Wiki write
access. Preparing files does not publish them. The generator updates the five
guides, preserves unrelated pages and existing navigation, adds missing navigation
links, converts cross-guide links to Wiki links, and uses raw JSON URLs for n8n
downloads. It does not write or require credentials.

If publishing through the GitHub Wiki editor, use the generated files as each
page's complete body and preserve the generated page names. Review Home and
the sidebar separately. After publishing, open each page and download the workflow
JSON links to confirm they refer to the intended commit.
