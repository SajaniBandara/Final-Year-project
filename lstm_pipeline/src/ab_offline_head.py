"""ab_offline_head.py -- offline ablations AB2, AB3, AB5 on the FINAL detector (classification head), supervisor 2026-10-11.
(The earlier ab2/ab3/poison_sweep scripts scored the reconstruction path; the deployed rule is the head with per-RSU benign quantile thresholds.)

Every arm uses the same simplified, fixed-hyperparameter federated scheme (R = 30 rounds, lr 1e-3, batch 64, E = 3 local epochs; the scheme of
ab2_centralized_baseline.py / ab3_feature_ablation.py, so no arm gets a bigger tuning budget), then the SAME head procedure as train_cls_event.py:
frozen encoder, fc_cls trained with weighted BCE on the seed 6-8 windows (event labels y_indep), per-RSU threshold = max(0.05, 99th percentile of the
RSU's benign validation P(attack)) on validation seeds 2,3, MCC pooled over A1,A2,A5-A8 + benign (and all eight) on validation seeds 2,3 and test seed 1.
Seed 1 never decides.

  --arm fed        federated autoencoder, BRFA-v2 aggregation (reference)
  --arm central    AB2: one autoencoder on the pooled benign windows of all RSUs (raw rows leave every RSU: M10 = number of rows)
  --arm zero3|zero4  AB3: pi_delay (feature 3) / pi_hop (feature 4) column zeroed in training AND inference, proofs still gate the rules
  --arm poison     AB5: --rho fraction of RSUs submit 50x-scaled weights each round; --agg brfa | fedavg; M8 = MCC(rho=0) - MCC(rho)
usage: python ab_offline_head.py --arm fed --seed 1 [--rho 0.1 --agg fedavg]  -> lstm_pipeline/ab_offline/<arm>_<agg>_rho<r>_seed<s>.json
"""
import argparse, json, math, os, sys, time
import numpy as np, torch, torch.nn as nn
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lstm_model import LSTMAutoencoder, N_FEATURES, seed_everything
import fed_aggregator as fa

REPO = Path(__file__).resolve().parents[2]; PRE = REPO / "lstm_pipeline" / "preprocessed"; OUT = REPO / "lstm_pipeline" / "ab_offline"
DEV = "cuda" if torch.cuda.is_available() else "cpu"
R_ROUNDS, LR, BATCH, E_LOCAL = 30, 1e-3, 64, 3
ALPHA, FLOOR = 0.01, 0.05

def mcc(tp, fp, fn, tn):
    d = math.sqrt(float(tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)); return 0.0 if d == 0 else (tp * tn - fp * fn) / d
def counts(y, p): return int(((y == 1) & (p == 1)).sum()), int(((y == 0) & (p == 1)).sum()), int(((y == 1) & (p == 0)).sum()), int(((y == 0) & (p == 0)).sum())

def load(mask_col):
    D = {}
    for s in ("train", "val", "test"):
        X = np.load(PRE / f"{s}_X.npy").astype(np.float32)
        if mask_col is not None: X[:, :, mask_col] = 0.0
        D[s] = dict(X=X, y=np.load(PRE / f"{s}_y_indep.npy").astype(np.float32), m=np.load(PRE / f"{s}_meta.npy"))
    return D

def train_autoencoder(D, arm, agg, rho, seed):
    tr = D["train"]; ben = tr["m"][:, 1] == 0
    model = LSTMAutoencoder(n_features=N_FEATURES).to(DEV)
    if arm == "central":
        fa.train_local_epochs(model, tr["X"][ben], LR, BATCH, R_ROUNDS * E_LOCAL)         # same total optimisation steps budget per round x epochs
        return model, int(ben.sum())
    rsus = sorted(set(tr["m"][:, 0].astype(int)))
    Xk = {k: tr["X"][ben & (tr["m"][:, 0] == k)] for k in rsus}; rsus = [k for k in rsus if len(Xk[k]) >= fa.MIN_BENIGN]
    n = [len(Xk[k]) for k in rsus]
    for rnd in range(R_ROUNDS):
        g = {k: v.detach().clone() for k, v in model.state_dict().items()}; flats = []
        for k in rsus:
            loc = LSTMAutoencoder(n_features=N_FEATURES).to(DEV); loc.load_state_dict(g)
            fa.train_local_epochs(loc, Xk[k], LR, BATCH, E_LOCAL); flats.append(fa.flatten_weights({a: b.detach().cpu() for a, b in loc.state_dict().items()}))
        if rho > 0: flats, _ = fa.apply_poisoning(flats, rsus, rho, "scale", seed=seed + rnd)
        if agg == "fedavg": mask = np.ones(len(rsus), dtype=bool)
        else: mask, _ = fa.krum_filter(flats, n, 2.0)
        flat = fa.weighted_fedavg(flats, n, mask)
        model.load_state_dict({k: v.to(DEV) for k, v in fa.unflatten_weights(flat, {a: b.detach().cpu() for a, b in model.state_dict().items()}).items()})
    return model, 0

def collapsed_result():
    """The aggregated model diverged (non-finite weights): it produces no usable score, so the detector flags nothing (MCC 0, DR 0, FPR 0)."""
    z = dict(MCC=0.0, DR=0.0, FPR=0.0)
    return {s: {k: dict(z) for k in ["pooled_A1A2A5-8+benign", "pooled_all8+benign"] + [f"A{a}" for a in range(1, 9)]} for s in ("val", "test")}

def head_and_eval(model, D):
    if not all(bool(torch.isfinite(p).all()) for p in model.state_dict().values() if p.dtype.is_floating_point):
        r = collapsed_result(); r["collapsed"] = True; return r
    model.eval()
    for p in model.parameters(): p.requires_grad = False
    for p in model.fc_cls.parameters(): p.requires_grad = True
    tr = D["train"]; y = torch.from_numpy(tr["y"]).to(DEV); pos = float(tr["y"].mean()); w = torch.tensor([(1 - pos) / max(pos, 1e-6)], device=DEV)
    Xtr = torch.from_numpy(tr["X"])
    with torch.no_grad(): Z = torch.cat([model.encode(Xtr[i:i + 2048].to(DEV)) for i in range(0, len(Xtr), 2048)])
    if not bool(torch.isfinite(Z).all()):
        r = collapsed_result(); r['collapsed'] = True; return r
    opt = torch.optim.Adam(model.fc_cls.parameters(), lr=1e-3); lf = nn.BCELoss(reduction="none"); n = len(y)
    for ep in range(40):
        perm = torch.randperm(n, device=DEV)
        for i in range(0, n, 512):
            b = perm[i:i + 512]; opt.zero_grad(); p = model.fc_cls(Z[b]).squeeze(-1).clamp(1e-7, 1 - 1e-7)
            (lf(p, y[b]) * torch.where(y[b] > 0.5, w, torch.ones_like(w))).mean().backward(); opt.step()
    def P(s):
        X = torch.from_numpy(D[s]["X"]); o = []
        with torch.no_grad():
            for i in range(0, len(X), 2048): o.append(model.fc_cls(model.encode(X[i:i + 2048].to(DEV))).squeeze(-1).cpu().numpy())
        return np.concatenate(o)
    Pv = P("val"); rv = D["val"]["m"][:, 0].astype(int); yv = D["val"]["y"].astype(int); theta = {}
    for r in range(64):
        m = (rv == r) & (yv == 0); theta[r] = max(FLOOR, float(np.quantile(Pv[m], 1 - ALPHA)) if m.sum() >= 20 else FLOOR)
    res = {}
    # audit 2026-10-17: the test split (seed 1) may be empty; AB3 is read on the Byzantine-clock validation runs (meta column 6), which is
    # where raw timestamps lie and the anchored proof column carries the information (supervisor decision 25).
    evals = [("val", "val", Pv, None)]
    if len(D["test"]["y"]) > 0: evals.append(("test", "test", P("test"), None))
    if D["val"]["m"].shape[1] >= 7:
        byz = D["val"]["m"][:, 6] == 1
        if byz.any(): evals += [("val_byz", "val", Pv, byz), ("val_clean", "val", Pv, ~byz)]
    for name_s, s, Ps, keep in evals:
        r = D[s]["m"][:, 0].astype(int); av = D[s]["m"][:, 1].astype(int); yy = D[s]["y"].astype(int)
        if keep is not None: r, av, yy, Ps = r[keep], av[keep], yy[keep], Ps[keep]
        pred = (Ps >= np.array([theta[x] for x in r])).astype(int); out = {}
        for name, sel in (("pooled_A1A2A5-8+benign", np.isin(av, [0, 1, 2, 5, 6, 7, 8])), ("pooled_all8+benign", np.ones(len(av), bool))):
            tp, fp, fn, tn = counts(yy[sel], pred[sel]); out[name] = dict(MCC=mcc(tp, fp, fn, tn), DR=tp / max(1, tp + fn), FPR=fp / max(1, fp + tn))
        for a in range(1, 9):
            sel = np.isin(av, [0, a]); tp, fp, fn, tn = counts(yy[sel], pred[sel]); out[f"A{a}"] = dict(MCC=mcc(tp, fp, fn, tn), DR=tp / max(1, tp + fn), FPR=fp / max(1, fp + tn))
        res[name_s] = out
    return res

def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("--arm", required=True, choices=["fed", "central", "zero3", "zero4", "poison"])
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("--rho", type=float, default=0.0); ap.add_argument("--agg", default="brfa", choices=["brfa", "fedavg"])
    a = ap.parse_args(); seed_everything(a.seed); OUT.mkdir(exist_ok=True)
    mask_col = {"zero3": 3, "zero4": 4}.get(a.arm)
    t0 = time.time(); D = load(mask_col)
    model, raw_rows = train_autoencoder(D, a.arm, a.agg, a.rho if a.arm == "poison" else 0.0, a.seed)
    res = head_and_eval(model, D)
    res.update(arm=a.arm, agg=a.agg, rho=a.rho, seed=a.seed, rounds=R_ROUNDS, raw_rows_leaving_rsus=raw_rows, seconds=round(time.time() - t0, 1))
    name = f"{a.arm}_{a.agg}_rho{a.rho:.2f}_seed{a.seed}.json"; json.dump(res, open(OUT / name, "w"), indent=1)
    o = res["val"]["pooled_A1A2A5-8+benign"]; b = res.get("val_byz", {}).get("pooled_A1A2A5-8+benign")
    print(f"{name}: val pooled MCC {o['MCC']:.3f} DR {o['DR']:.3f} FPR {o['FPR']:.4f}" + (f" | Byzantine-clock val {b['MCC']:.3f}" if b else "") + f" | {res['seconds']} s")
if __name__ == "__main__": main()
