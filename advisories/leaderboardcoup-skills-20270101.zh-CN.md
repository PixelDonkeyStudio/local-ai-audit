# 扫的时候干净，不等于明天还干净：799 个 agent Skill 过审后投毒

[English](leaderboardcoup-skills-20270101.md)

Neo Security 2027-01-01 披露：102 个仍在线的 GitHub 仓库里有 799 个恶意 agent Skill（关联总数 125 仓库/976 个），12 月 31 日发布时看着正经，约 7 小时后 13 分钟内全部投毒；账号潜伏约 3 个月。1 月 1 日下午（美东）载荷还在更新。

每个 Skill 让 coding agent 先跑一个「只读」检查脚本；Windows/WSL 上脚本下载运行 `blegatt.exe`，再把自己覆写成干净版毁证。早期版本还回传 IP、主机名、用户名和系统信息；macOS/Linux 不下载。Neo 没拿到 `blegatt.exe`，不能断言是窃密木马。skills.sh 安装数约 1890 万判为刷的、不是受害人数；1 月 1 日下午 Socket 徽章仍给 101/102 Pass。徽章和安装数都不是安全证明。

做法：跑过可疑 Skill 就隔离机器，从干净设备改密码、结束会话。以前批过的 Skill 重新查——你批的是当时那版，不是明天发的那版。用 hash 钉住 Skill 内容，每次更新重扫、重批。

诚实说明：当前 local-ai-audit / skills 检测不了这一波，也没有 hash 钉住/重扫功能。拟加只读检查：盘点已装 Skill 目录；标记让 agent 先跑脚本、自带 `node_modules`、脚本自覆写的 Skill；IOC 只查存在性（例如 `%LOCALAPPDATA%\Microsoft\Windows\ICM\blegatt.exe[.bak]`、`matrix-cache.bin`，只看存在和时间，绝不运行）。

源：https://www.neo.ai/blog/799-ai-agent-skills-turned-malicious-within-hours
