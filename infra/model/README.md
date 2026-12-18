# The model in front of the SOC

`infra/mlgate.py` runs it. It is **Kit-1 Lite** by WardenFox, a small character CNN that reads one web request and answers safe, traversal,
xss or sqli. Nobody here trained or changed it.

- From: https://huggingface.co/wardenfox/kit-1-lite, revision `9be79a9e8b0435fb81800322e91b33b9a58e97eb`, taken 2026-12-17.
- Licence: MIT (`LICENSE`). Its training data names its own sources in `NOTICE`; their licences are in `licences/`.
- The two files are opened only if their SHA-256 is the one written in `infra/mlgate.py`. The weights are read with `allow_pickle=False`, so the
  file can hold numbers only and cannot run anything.

What we measured on data the model was not made from is in `CHANGELOG.md` (2026-12-17). It is a fast first filter, not a replacement for the SOC.
