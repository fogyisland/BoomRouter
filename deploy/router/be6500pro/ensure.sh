#!/bin/sh
# BOOMRouter · 小米 BE6500 Pro 看门狗（兼容旧 cron 入口）
# 真正的启停 / 守护 / 防火墙逻辑都在 start.sh（幂等：
# 未运行时拉起进程，运行中补齐 TUN / 转发 / 防火墙规则并轮转日志）。
BASE=${BR_BASE:-/data/other/boomingrouter}
exec /bin/sh "$BASE/start.sh" start
