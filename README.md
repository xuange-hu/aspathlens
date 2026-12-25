# aspathlens


[![ci](https://github.com/xuange-hu/aspathlens/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/aspathlens/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/aspathlens/releases/tag/v1)

BGP route policy anomaly detector。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd aspathlens
python -m pip install "aspathlens @ git+https://github.com/xuange-hu/aspathlens@v1"
python -m aspathlens --policy config/example.policy
python -m aspathlens --policy config/example.policy --format json
python -m aspathlens --policy config/example.policy --fail-on high
```

第一条命令输出：

```text
aspathlens report
  routes      : 3
  findings    : 8
  [high    ] AP001 example.policy:2 private ASN in public path
             evidence: asn=64512 | route 10.0.0.0/8 64512 65000 permit rov=yes max-prefix=100
  [high    ] AP001 example.policy:3 private ASN in public path
             evidence: asn=65000 | route 192.0.2.0/25 65000 65000 65000 65000 65000 65000 65000 permit rov=no
  [high    ] AP003 example.policy:3 over-specific prefix
             evidence: prefix=192.0.2.0/25 len=25/32 | route 192.0.2.0/25 65000 65000 65000 65000 65000 65000 65000 permit rov=no
  [high    ] AP005 example.policy:3 route without ROV validation
             evidence: route 192.0.2.0/25 65000 65000 65000 65000 65000 65000 65000 permit rov=no
  [high    ] AP001 example.policy:4 private ASN in public path
             evidence: asn=65010 | route 203.0.113.0/24 65010 permit max-prefix=50
  [high    ] AP005 example.policy:4 route without ROV validation
             evidence: route 203.0.113.0/24 65010 permit max-prefix=50
  [medium  ] AP002 example.policy:3 excessive AS prepend
             evidence: asn=65000 prepends=7 | route 192.0.2.0/25 65000 65000 65000 65000 65000 65000 65000 permit rov=no
  [medium  ] AP004 example.policy:3 no max-prefix guard
             evidence: route 192.0.2.0/25 65000 65000 65000 65000 65000 65000 65000 permit rov=no
  note: policy text may not reflect live RIB; cross-check with route views before acting
```

## 设计要点

- Private ASN ranges are checked numerically, not by string prefix.
- Prepend abuse is measured by the maximum repeat count in a path.
- ROV and max-prefix are treated as required options on every permit route.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
