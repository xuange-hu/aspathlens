# aspathlens

BGP route policy anomaly detector。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd aspathlens
python -m pip install -e .
python -m aspathlens --policy config/example.policy
python -m aspathlens --policy config/example.policy --format json
python -m aspathlens --policy config/example.policy --fail-on high
```

## 设计要点

- Private ASN ranges are checked numerically, not by string prefix.
- Prepend abuse is measured by the maximum repeat count in a path.
- ROV and max-prefix are treated as required options on every permit route.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
