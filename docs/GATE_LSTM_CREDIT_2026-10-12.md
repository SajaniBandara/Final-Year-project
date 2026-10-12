# Node cycles credited to the LSTM, gate runs d8196c7 (no new runs)

Seeds 2 and 3, p20 and p40, detection only, full arm, event-scored (45 s warm-up, 64 RSUs, 135 cycles). "Rules only" = same event log scored with the LSTM alarm bit removed. "LSTM adds" = full minus rules only, in node cycles (TP gained, FP gained). "LSTM alone" = scored on the LSTM bit only.

| attack | p | seed | full TP | full FP | rules-only TP | rules-only FP | LSTM alone TP | LSTM alone FP | LSTM adds TP | LSTM adds FP |
|---|---|---|---|---|---|---|---|---|---|---|
| A1 | 20 | 2 | 211 | 2 | 191 | 2 | 170 | 0 | +20 | +0 |
| A1 | 20 | 3 | 248 | 0 | 226 | 0 | 196 | 0 | +22 | +0 |
| A1 | 40 | 2 | 392 | 0 | 357 | 0 | 287 | 0 | +35 | +0 |
| A1 | 40 | 3 | 438 | 2 | 402 | 2 | 336 | 0 | +36 | +0 |
| A2 | 20 | 2 | 762 | 2 | 545 | 1 | 655 | 1 | +217 | +1 |
| A2 | 20 | 3 | 853 | 3 | 551 | 3 | 769 | 0 | +302 | +0 |
| A2 | 40 | 2 | 1304 | 12 | 930 | 12 | 1162 | 0 | +374 | +0 |
| A2 | 40 | 3 | 1271 | 10 | 873 | 10 | 1186 | 0 | +398 | +0 |
| A4 | 20 | 2 | 3872 | 1 | 3869 | 1 | 150 | 0 | +3 | +0 |
| A4 | 20 | 3 | 3709 | 0 | 3701 | 0 | 179 | 0 | +8 | +0 |
| A4 | 40 | 2 | 4230 | 0 | 4211 | 0 | 323 | 0 | +19 | +0 |
| A4 | 40 | 3 | 4210 | 0 | 4194 | 0 | 378 | 0 | +16 | +0 |
| A6 | 20 | 2 | 1834 | 13 | 1386 | 11 | 971 | 2 | +448 | +2 |
| A6 | 20 | 3 | 2081 | 6 | 1553 | 6 | 1270 | 0 | +528 | +0 |
| A6 | 40 | 2 | 2857 | 0 | 2189 | 0 | 2129 | 0 | +668 | +0 |
| A6 | 40 | 3 | 3054 | 11 | 2264 | 11 | 2331 | 0 | +790 | +0 |
| A7 | 20 | 2 | 919 | 291 | 916 | 290 | 14 | 5 | +3 | +1 |
| A7 | 20 | 3 | 991 | 286 | 982 | 282 | 72 | 10 | +9 | +4 |
| A7 | 40 | 2 | 1566 | 6 | 1395 | 6 | 430 | 0 | +171 | +0 |
| A7 | 40 | 3 | 1719 | 18 | 1649 | 18 | 322 | 0 | +70 | +0 |

Pooled over the 20 runs: full 36,521 TP and 663 FP node cycles; the LSTM adds **4,137 TP and 8 FP**. Of the FP, 655 come from the rule signatures (A7 p20: 281-290 per run, the witness path).
