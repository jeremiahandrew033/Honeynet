"""Bounded feature distribution comparison against the signed training reference."""
from contextlib import closing
import numpy as np
from database import get_connection
from src.ml.features import FEATURE_NAMES, extract_features

# Fixed bins make reference and observed distributions reproducible.
BINS = ((1,5,15,60,180,600),(1,2,5,10,20),(1,2,5),(1,3,10,30),(1,2,5),(1,),(1,),(1,))
MIN_SAMPLE = 100
MAX_SAMPLE = 1000
SHIFT_THRESHOLD = 0.25


def distribution(X):
    X=np.asarray(X,dtype=float)
    if X.ndim != 2 or X.shape[1] != len(FEATURE_NAMES) or not len(X) or not np.isfinite(X).all():
        raise ValueError("Invalid feature distribution.")
    return {name:(np.bincount(np.searchsorted(edges,X[:,i],side="right"),minlength=len(edges)+1)/len(X)).tolist()
            for i,(name,edges) in enumerate(zip(FEATURE_NAMES,BINS))}


def compare(reference, X):
    if len(X)<MIN_SAMPLE:
        return {"status":"INSUFFICIENT_DATA","samples":len(X),"minimum_samples":MIN_SAMPLE,"features":[]}
    observed=distribution(X)
    rows=[]
    for name in FEATURE_NAMES:
        p=np.asarray(reference[name],dtype=float); q=np.asarray(observed[name],dtype=float)
        if p.shape!=q.shape or not np.isfinite(p).all() or (p<0).any() or not np.isclose(p.sum(),1):
            raise ValueError("Invalid training reference.")
        distance=float(np.abs(p-q).sum()/2)
        rows.append({"feature":name,"distance":round(distance,4),"shift":distance>=SHIFT_THRESHOLD})
    return {"status":"SHIFT_OBSERVED" if any(r["shift"] for r in rows) else "NO_LARGE_SHIFT",
            "samples":len(X),"minimum_samples":MIN_SAMPLE,"threshold":SHIFT_THRESHOLD,"features":rows}


def monitor_distribution(db,reference):
    if not reference:
        return {"status":"REFERENCE_UNAVAILABLE","samples":0,"features":[]}
    # Use locally assigned creation time and a bounded recent cohort; no raw payloads.
    with closing(get_connection(db)) as conn:
        rows=conn.execute("SELECT "+",".join(FEATURE_NAMES)+" FROM sessions WHERE status='closed' ORDER BY created_at DESC,session_id DESC LIMIT ?",(MAX_SAMPLE,)).fetchall()
    return compare(reference,[extract_features(dict(row)) for row in rows])
