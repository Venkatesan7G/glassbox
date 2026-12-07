# glassbox.spec — generated, verified ✓
app: api
arch: x86_64
runtime:
  python: 3.12.7
packages:
  flask: 3.0.3
  gunicorn: 22.0.0
system:
  - openssl 3.0.13
  - ca-certificates 2024.2
  - tzdata 2024a
run: gunicorn app:app -b 0.0.0.0:5000
listens: [5000]
egress: [api.stripe.com:443]
writes: [./data]
health: GET /healthz
resources_observed: { memory_peak: 142M, cpu_avg: 0.08 }
