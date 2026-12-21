# Post drafts — CVE-2026-155917 (2026-12-21)

Status: DRAFTS ONLY. local-ai-audit is not published yet — do not post
until the repo is up under PixelDonkeyStudio and the command below works
from a fresh clone. No claim that any current published tool detects
this CVE; the check was added 2026-12-21 and is tested (33 tests).

---

## GitHub (repo README advisory section / Discussions / release note)

Title: ComfyUI-Easy-Use CVE-2026-155917 — check your version / 查一下你的版本

Body: use advisories/CVE-2026-155917.md + CVE-2026-155917.zh-CN.md as-is
(EN first, 中文 linked at top). One command up top:

```bash
PYTHONPATH=src python -m local_ai_audit scan --comfyui-dir /path/to/ComfyUI
```

## Hugging Face (Space README banner / community post)

Short version, bilingual, link back to the GitHub advisory:

> ⚠️ ComfyUI-Easy-Use 1.3.6–1.4.2: a shared workflow can run code on
> your machine (CVE-2026-155917). Fix is on upstream main, no release
> yet. Don't load workflows from strangers until you update.
> ⚠️ ComfyUI-Easy-Use 1.3.6–1.4.2：别人分享的工作流能在你机器上跑代码
> （CVE-2026-155917）。补丁在上游 main，正式版还没出。更新之前别加载
> 来历不明的工作流。

## H3 pack users (note to add to pack README)

> Using ComfyUI-Easy-Use with these workflows? Versions 1.3.6–1.4.2
> have CVE-2026-155917 — update Easy-Use to current main first, and
> don't run workflows from untrusted sources.
> 用这些工作流时装了 ComfyUI-Easy-Use？1.3.6–1.4.2 有
> CVE-2026-155917——先把 Easy-Use 更新到最新 main，来历不明的工作流
> 别跑。

## Do not claim

- Do not say a fixed release exists (none as of 2026-12-21; one
  secondary source said "upgrade to 1.4.3" — unverified, do not repeat).
- Do not say it's being exploited (no confirmed exploitation found).
- Do not say local-ai-audit "protects" anyone — it reads a version
  number and one file, read-only. That's it.
