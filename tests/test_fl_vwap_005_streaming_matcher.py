from __future__ import annotations

from collections import Counter
from fibolearn.research.phase3b_cross_riskset import match_controls_for_cross, stream_match_controls_for_cross


def _smoke_rows():
    common = dict(symbol='BTC', percentage='1', direction='BUY', active_step=0,
                  partition='TRAIN', episode_start_timestamp_ms=0, start_timestamp_ms=0,
                  tp_or_terminal_timestamp_ms=4000, pn_plus_1_timestamp_ms=3000,
                  intrabar_order_ambiguous=False, start_feature={'condition_present': False},
                  obs_start_timestamp_ms=0, obs_end_timestamp_ms=4000)
    treated = [dict(common, episode_key='treated', cross_timestamp_ms=1000, cross_elapsed_ms=1000,
                    cross_feature={'cross_timestamp_ms': 1000}, post_cross_outcome='progression')]
    controls = [dict(common, episode_key=f'control-{i}', cross_timestamp_ms=None, cross_elapsed_ms=None,
                     post_cross_outcome='regression') for i in range(3)]
    return treated + controls, treated, controls


def _flatten_old(matched):
    out = []
    for m in matched['matched_sets']:
        t = m['treated']
        for c in m['controls']:
            out.append((t['episode_key'], c['episode_key'], int(c['control_landmark_ms']), float(m['control_weight_each'])))
    return out


def test_streaming_matcher_matches_synthetic_smoke_assignments():
    rows, treated, controls = _smoke_rows()
    old = match_controls_for_cross(treated, controls, k=5)
    new = list(stream_match_controls_for_cross(treated, controls, k=5))
    old_flat = _flatten_old(old)
    new_flat = [(r['treated_episode_key'], r['control_episode_key'], int(r['control_landmark_ms']), float(r['control_weight'])) for r in new]
    assert old_flat == new_flat
    assert len(old_flat) == 3
    assert Counter(k for k, _, _, _ in old_flat)


def test_streaming_matcher_is_deterministic_twice():
    _, treated, controls = _smoke_rows()
    from fibolearn.research.phase3b_cross_riskset import stream_match_controls_for_cross
    a = list(stream_match_controls_for_cross(treated, controls, k=5))
    b = list(stream_match_controls_for_cross(treated, controls, k=5))
    assert a == b
