# Clean when scanned is not clean tomorrow: 799 agent skills poisoned after review

[简体中文](leaderboardcoup-skills-20270101.zh-CN.md)

Neo Security reported on 2027-01-01 that 799 malicious agent skills in 102 still-live GitHub repositories (125 repos / 976 skills linked in total) were published looking legitimate on Dec 31, then poisoned about 7 hours later within 13 minutes. Accounts had sat dormant for roughly 3 months. Payloads were still being updated on Jan 1 afternoon ET.

Each skill told the coding agent to first run a "read-only" check script. On Windows/WSL that script downloaded and ran `blegatt.exe`, then overwrote itself with a clean version to destroy evidence. Early versions also sent IP, hostname, username and system info; macOS/Linux did not download. Neo did not obtain `blegatt.exe`, so do not call it a confirmed stealer. Install counts (about 18.9M on skills.sh) were judged faked, not victim counts, and a Socket badge still showed 101/102 Pass on Jan 1 afternoon. Badges and install counts are not proof of safety.

Do this: if you ran a suspect skill, isolate the machine, and change passwords / end sessions from a clean device. Re-check skills you approved earlier — approval was for the version you saw, not the version served tomorrow. Pin skill content by hash and re-scan + re-approve on every update.

Honest limit: current local-ai-audit / skills do not detect this wave, and have no hash-pinning or re-scan feature. Proposed read-only checks: inventory installed skill directories; flag skills that tell the agent to run a script first, bundle `node_modules`, or self-overwrite; IOC presence checks only (for example `%LOCALAPPDATA%\Microsoft\Windows\ICM\blegatt.exe[.bak]`, `matrix-cache.bin` — presence and timestamps only, never execute).

Source: https://www.neo.ai/blog/799-ai-agent-skills-turned-malicious-within-hours
