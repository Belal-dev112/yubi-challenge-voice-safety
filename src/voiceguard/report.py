"""Self-contained HTML review dashboard. All call content is escaped."""

import heapq
import html
import json
import math
from pathlib import Path

from voiceguard.engine import VERDICT_NAMES, VIOLATION
from voiceguard.policies import INTEGRITY, POLICIES
from voiceguard.store import AuditStore

_QUEUE_LIMIT = 200
_NAMES = {**POLICIES, INTEGRITY: "Record integrity"}

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>VoiceGuard · Post-Call Safety Audit</title>
<style>
:root{{
  --bg:#050506;
  --bg-glow:radial-gradient(ellipse 75% 42% at 50% -6%,rgba(225,29,72,.13),transparent 70%);
  --surface:#0b0c0f;
  --surface-2:#121318;
  --surface-hover:#171920;
  --topbar:rgba(5,5,6,.84);
  --ink:#f5f5f7;
  --ink-2:#a1a1aa;
  --mute:#636670;
  --line:#1c1e25;
  --line-strong:#2c2f3a;
  --cherry:#ff2a55;
  --cherry-dim:#e11d48;
  --cherry-bg:rgba(255,42,85,.10);
  --cherry-line:rgba(255,42,85,.36);
  --cherry-glow:0 0 24px rgba(255,42,85,.18);
  --warn:#eab308;
  --warn-bg:rgba(234,179,8,.09);
  --warn-line:rgba(234,179,8,.30);
  --ok:#34d399;
  --ok-bg:rgba(52,211,153,.09);
  --ok-line:rgba(52,211,153,.30);
  --mono:ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace;
  --sans:ui-sans-serif,-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",system-ui,sans-serif;
  --radius:12px;
  --radius-sm:7px;
}}
:root[data-theme="light"]{{
  --bg:#f8f7f4;
  --bg-glow:radial-gradient(ellipse 75% 42% at 50% -6%,rgba(190,18,60,.06),transparent 70%);
  --surface:#ffffff;
  --surface-2:#f1efe9;
  --surface-hover:#ebe8e0;
  --topbar:rgba(248,247,244,.88);
  --ink:#09090b;
  --ink-2:#52525b;
  --mute:#8b8b95;
  --line:#e5e3dc;
  --line-strong:#d4d0c5;
  --cherry:#be123c;
  --cherry-dim:#9f1239;
  --cherry-bg:rgba(190,18,60,.08);
  --cherry-line:rgba(190,18,60,.28);
  --cherry-glow:0 0 20px rgba(190,18,60,.08);
  --warn:#a16207;
  --warn-bg:#fef9e7;
  --warn-line:#f0d788;
  --ok:#047857;
  --ok-bg:#ecfdf5;
  --ok-line:#a7f3d0;
}}
*{{box-sizing:border-box}}
html,body{{
  margin:0;padding:0;background:var(--bg);color:var(--ink);
  font:14px/1.55 var(--sans);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;
}}
body{{background-image:var(--bg-glow);background-repeat:no-repeat;min-height:100vh}}
::-webkit-scrollbar{{width:7px;height:7px}}
::-webkit-scrollbar-track{{background:transparent}}
::-webkit-scrollbar-thumb{{background:var(--line-strong);border-radius:999px}}
::-webkit-scrollbar-thumb:hover{{background:var(--mute)}}

.topbar{{
  position:sticky;top:0;z-index:30;
  background:var(--topbar);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
  border-bottom:1px solid var(--line);
}}
.topbar-inner{{
  max-width:1320px;margin:0 auto;padding:11px 24px;
  display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;
}}
.brand{{display:flex;align-items:center;gap:12px}}
.brand-mark{{
  width:30px;height:30px;display:grid;place-items:center;border:1px solid var(--cherry-line);
  border-radius:8px;background:var(--cherry-bg);color:var(--cherry);flex-shrink:0;
  box-shadow:var(--cherry-glow);
}}
.brand-title{{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}}
.brand-name{{font-weight:600;letter-spacing:-0.025em;font-size:15px}}
.brand-sub{{color:var(--mute);font:500 11px var(--mono);letter-spacing:0.08em}}

.top-nav{{display:flex;align-items:center;gap:6px;flex-wrap:wrap}}
.nav-link{{
  padding:5px 11px;border-radius:999px;border:1px solid transparent;
  background:transparent;color:var(--ink-2);font:500 12.5px var(--sans);cursor:pointer;
  text-decoration:none;transition:color .15s,background .15s,border-color .15s;
}}
.nav-link:hover{{color:var(--ink);background:var(--surface-2)}}
.nav-cta{{
  display:inline-flex;align-items:center;gap:6px;
  padding:6px 13px;border-radius:999px;border:1px solid var(--cherry-line);
  background:var(--cherry);color:#fff;font:600 12.5px var(--sans);cursor:pointer;
  box-shadow:var(--cherry-glow);transition:background .15s,transform .1s;
}}
.nav-cta:hover{{background:var(--cherry-dim)}}
.nav-cta:active{{transform:translateY(1px)}}
.nav-outline{{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 11px;border-radius:999px;border:1px solid var(--line-strong);
  background:var(--surface);color:var(--ink);font:500 12.5px var(--sans);cursor:pointer;
  transition:border-color .15s,background .15s;
}}
.nav-outline:hover{{border-color:var(--cherry-line);background:var(--surface-2)}}

.menu-wrap{{position:relative}}
.dropdown{{
  position:absolute;right:0;top:calc(100% + 8px);min-width:240px;z-index:40;
  background:var(--surface);border:1px solid var(--line-strong);border-radius:var(--radius);
  padding:6px;box-shadow:0 16px 40px rgba(0,0,0,.45);
}}
.dropdown[hidden]{{display:none}}
.drop-item{{
  width:100%;text-align:left;border:none;background:transparent;color:var(--ink);
  padding:8px 10px;border-radius:7px;font:12.5px var(--sans);cursor:pointer;
  display:flex;align-items:center;justify-content:space-between;gap:10px;
}}
.drop-item:hover{{background:var(--surface-2)}}
.drop-hint{{font:11px var(--mono);color:var(--mute)}}
.drop-sep{{height:1px;background:var(--line);margin:5px 4px}}

.top-meta{{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.chip{{
  display:inline-flex;align-items:center;gap:7px;
  padding:4px 10px;border:1px solid var(--line);border-radius:999px;
  background:var(--surface);color:var(--ink-2);font:11.5px var(--mono);white-space:nowrap;
}}
.chip-dot{{width:6px;height:6px;border-radius:50%;background:var(--cherry);box-shadow:0 0 8px var(--cherry)}}
.icon-btn{{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 11px;border:1px solid var(--line);border-radius:999px;
  background:var(--surface);color:var(--ink-2);font:500 12px var(--sans);cursor:pointer;
  transition:border-color .15s,color .15s,background .15s;
}}
.icon-btn:hover{{border-color:var(--cherry-line);color:var(--ink);background:var(--surface-2)}}

.page{{max-width:1320px;margin:0 auto;padding:28px 24px 56px}}
.hero{{margin-bottom:28px}}
.hero-head{{
  display:flex;align-items:flex-end;justify-content:space-between;gap:16px;
  flex-wrap:wrap;margin-bottom:18px;
}}
.eyebrow{{
  display:inline-flex;align-items:center;gap:8px;font:500 11px var(--mono);
  letter-spacing:0.1em;text-transform:uppercase;color:var(--cherry);margin-bottom:6px;
}}
.eyebrow::before{{content:"";width:14px;height:1px;background:var(--cherry)}}
.hero-head h1{{margin:0;font-size:28px;font-weight:600;letter-spacing:-0.035em;line-height:1.12}}
.hero-note{{margin:6px 0 0;color:var(--ink-2);font-size:13px}}
.kbd-hints{{display:flex;gap:12px;color:var(--mute);font-size:12px;align-items:center}}
kbd{{
  font:11px var(--mono);padding:2px 6px;border:1px solid var(--line-strong);
  border-bottom-width:2px;border-radius:4px;background:var(--surface);color:var(--ink-2);
}}

.hero-grid{{display:grid;grid-template-columns:1fr 270px;gap:16px;align-items:stretch}}
.kpi-strip{{
  display:grid;grid-template-columns:repeat(5,minmax(0,1fr));
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  overflow:hidden;box-shadow:inset 0 1px 0 rgba(255,255,255,.03);
}}
.kpi{{
  padding:20px 18px;border-right:1px solid var(--line);
  display:flex;flex-direction:column;justify-content:space-between;gap:14px;
  position:relative;transition:background .15s;
}}
.kpi:hover{{background:var(--surface-2)}}
.kpi:last-child{{border-right:none}}
.kpi.is-viol{{background:linear-gradient(180deg,var(--cherry-bg),transparent 72%)}}
.kpi-label{{display:flex;align-items:center;gap:7px;font:500 11.5px var(--mono);
  text-transform:uppercase;letter-spacing:0.06em;color:var(--ink-2)}}
.dot{{width:6px;height:6px;border-radius:50%;background:var(--mute);flex-shrink:0}}
.dot.PASS{{background:var(--ok)}}
.dot.REVIEW{{background:var(--warn)}}
.dot.VIOLATION{{background:var(--cherry);box-shadow:0 0 8px var(--cherry)}}
.kpi-val-row{{display:flex;align-items:baseline;justify-content:space-between;gap:8px}}
.kpi-val{{font-size:32px;font-weight:500;letter-spacing:-0.04em;font-variant-numeric:tabular-nums;line-height:1}}
.kpi-val.PASS{{color:var(--ok)}}
.kpi-val.REVIEW{{color:var(--warn)}}
.kpi-val.VIOLATION{{color:var(--cherry)}}
.kpi-pct{{font:12px var(--mono);color:var(--mute);font-variant-numeric:tabular-nums}}

.ring-card{{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  padding:16px 18px;display:flex;align-items:center;gap:16px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.03);
}}
.ring-svg{{width:82px;height:82px;flex-shrink:0;transform:rotate(-90deg)}}
.ring-meta{{display:flex;flex-direction:column;gap:5px;min-width:0;flex:1}}
.ring-title{{font:500 11px var(--mono);text-transform:uppercase;letter-spacing:0.08em;color:var(--mute)}}
.ring-big{{font:600 22px var(--mono);letter-spacing:-0.03em;color:var(--ink);line-height:1.1}}
.ring-legend{{display:flex;flex-direction:column;gap:3px;font:11.5px var(--mono);color:var(--ink-2);margin-top:2px}}
.ring-leg-row{{display:flex;align-items:center;justify-content:space-between;gap:8px}}
.ring-leg-l{{display:inline-flex;align-items:center;gap:6px}}

.spectrum{{
  margin-top:10px;display:flex;height:4px;border-radius:999px;overflow:hidden;
  background:var(--surface-2);gap:2px;
}}
.spec-seg{{height:100%;transition:width .25s ease}}
.spec-pass{{background:var(--ok)}}.spec-review{{background:var(--warn)}}.spec-viol{{background:var(--cherry)}}

.overview{{display:grid;grid-template-columns:1.25fr 1fr;gap:20px;margin:26px 0}}
.overview.single{{grid-template-columns:1fr}}
.panel{{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  overflow:hidden;box-shadow:inset 0 1px 0 rgba(255,255,255,.03);
}}
.panel-head{{
  padding:14px 18px;border-bottom:1px solid var(--line);
  display:flex;align-items:center;justify-content:space-between;gap:12px;
}}
.panel-title{{margin:0;font-size:13px;font-weight:600;letter-spacing:-0.01em}}
.panel-sub{{font:12px var(--mono);color:var(--mute)}}

table{{width:100%;border-collapse:collapse}}
th,td{{padding:10px 16px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}}
th{{
  font:500 10.5px var(--mono);text-transform:uppercase;letter-spacing:0.08em;
  color:var(--mute);background:var(--surface);
}}
tr:last-child td{{border-bottom:none}}
.num{{text-align:right;font-family:var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap}}
.policy-row{{cursor:pointer;transition:background .12s;border-left:2px solid transparent}}
.policy-row:hover{{background:var(--surface-2)}}
.policy-row.is-filtered{{background:var(--cherry-bg)}}
.policy-cell{{display:flex;align-items:center;gap:10px}}
.p-code{{
  font:600 11px var(--mono);padding:2px 7px;border-radius:5px;
  background:var(--surface-2);border:1px solid var(--line);color:var(--ink-2);flex-shrink:0;
}}
.policy-row.is-filtered .p-code{{background:var(--cherry);color:#fff;border-color:var(--cherry)}}
.p-bar-wrap{{
  width:88px;height:5px;border-radius:999px;background:var(--surface-2);
  overflow:hidden;display:flex;margin-left:auto;
}}
.p-bar-v{{background:var(--cherry);height:100%}}
.p-bar-r{{background:var(--warn);height:100%}}

.ci-track{{
  position:relative;width:112px;height:14px;display:inline-flex;align-items:center;vertical-align:middle;
}}
.ci-axis{{position:absolute;left:0;right:0;height:1px;background:var(--line-strong)}}
.ci-band{{position:absolute;height:5px;border-radius:999px;background:var(--ink-2);opacity:.28}}
.ci-dot{{position:absolute;width:7px;height:7px;border-radius:50%;background:var(--ink);transform:translateX(-50%)}}
.ci-track.risk .ci-band{{background:var(--cherry);opacity:.38}}
.ci-track.risk .ci-dot{{background:var(--cherry);box-shadow:0 0 8px var(--cherry)}}

.quarantine-box{{margin:0 0 26px}}
.quarantine-summary{{
  list-style:none;padding:13px 18px;cursor:pointer;display:flex;align-items:center;
  justify-content:space-between;gap:12px;user-select:none;
}}
.quarantine-summary::-webkit-details-marker{{display:none}}
.quarantine-summary:hover{{background:var(--surface-2)}}
.q-badge{{
  font:500 11px var(--mono);padding:3px 9px;border-radius:999px;
  background:var(--cherry-bg);color:var(--cherry);border:1px solid var(--cherry-line);
}}

.workspace-head{{
  display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;
  margin-bottom:12px;
}}
.workspace-head h2{{margin:0;font-size:17px;font-weight:600;letter-spacing:-0.02em}}
.controls{{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
.seg-group{{
  display:inline-flex;padding:3px;background:var(--surface);border:1px solid var(--line);
  border-radius:9px;gap:2px;
}}
.seg-btn{{
  border:none;background:transparent;color:var(--ink-2);font:500 12px var(--sans);
  padding:5px 11px;border-radius:6px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;
  transition:background .12s,color .12s;
}}
.seg-btn:hover{{color:var(--ink)}}
.seg-btn.active{{background:var(--cherry);color:#fff}}
.seg-btn[hidden]{{display:none}}
.seg-count{{font:11px var(--mono);opacity:.82}}

.ctl-select,.ctl-search{{
  height:32px;padding:0 11px;border:1px solid var(--line);border-radius:8px;
  background:var(--surface);color:var(--ink);font:12.5px var(--sans);outline:none;
  transition:border-color .15s,box-shadow .15s;
}}
.ctl-select:focus,.ctl-search:focus{{border-color:var(--cherry-line);box-shadow:0 0 0 3px var(--cherry-bg)}}
.ctl-search{{width:220px}}
.ctl-search::placeholder{{color:var(--mute)}}
.clear-btn{{
  height:32px;padding:0 10px;border:1px solid var(--cherry-line);border-radius:8px;
  background:var(--cherry-bg);color:var(--cherry);font:500 12px var(--mono);cursor:pointer;
}}
.clear-btn[hidden]{{display:none}}

.split{{
  display:grid;grid-template-columns:360px minmax(0,1fr);
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  overflow:hidden;height:660px;box-shadow:inset 0 1px 0 rgba(255,255,255,.03);
}}
.rail{{border-right:1px solid var(--line);overflow-y:auto;background:var(--surface);display:flex;flex-direction:column}}
.q-item{{
  appearance:none;border:none;border-bottom:1px solid var(--line);background:transparent;
  color:inherit;text-align:left;padding:13px 16px 12px 14px;cursor:pointer;width:100%;
  display:flex;flex-direction:column;gap:6px;position:relative;
  border-left:3px solid transparent;transition:background .1s,border-color .1s;
}}
.q-item[hidden]{{display:none}}
.q-item:hover{{background:var(--surface-2)}}
.q-item.is-active{{background:var(--surface-hover);border-left-color:var(--ink)}}
.q-item.is-active[data-v="VIOLATION"]{{background:linear-gradient(90deg,var(--cherry-bg),var(--surface-hover) 70%);border-left-color:var(--cherry)}}
.q-item.is-active[data-v="REVIEW"]{{border-left-color:var(--warn)}}
.q-item.is-active[data-v="PASS"]{{border-left-color:var(--ok)}}
.q-top{{display:flex;align-items:center;justify-content:space-between;gap:8px}}
.q-id{{font:600 12.5px var(--mono);color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.pill{{
  display:inline-flex;align-items:center;gap:4px;font:600 10px var(--mono);
  padding:2px 8px;border-radius:999px;letter-spacing:0.05em;flex-shrink:0;
}}
.pill.VIOLATION{{color:var(--cherry);background:var(--cherry-bg);border:1px solid var(--cherry-line)}}
.pill.REVIEW{{color:var(--warn);background:var(--warn-bg);border:1px solid var(--warn-line)}}
.pill.PASS{{color:var(--ok);background:var(--ok-bg);border:1px solid var(--ok-line)}}
.q-meta{{display:flex;align-items:center;justify-content:space-between;font:11.5px var(--mono);color:var(--mute)}}
.q-tags{{display:flex;flex-wrap:wrap;gap:4px}}
.tag{{
  font:10.5px var(--mono);padding:1px 6px;border-radius:4px;
  background:var(--surface-2);color:var(--ink-2);border:1px solid var(--line);
}}
.tag.added{{color:var(--cherry);border-color:var(--cherry-line);background:var(--cherry-bg)}}
.q-prio-bar{{height:2px;width:100%;background:var(--line);border-radius:999px;overflow:hidden;margin-top:2px}}
.q-prio-fill{{height:100%;background:var(--warn)}}
.q-item[data-v="VIOLATION"] .q-prio-fill{{background:var(--cherry)}}
.q-item[data-v="PASS"] .q-prio-fill{{background:var(--ok)}}

.inspector{{overflow-y:auto;background:var(--bg);padding:20px 24px}}
.call-detail[hidden]{{display:none}}
.detail-head{{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  padding:16px 18px;margin-bottom:14px;
}}
.detail-title-row{{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}}
.detail-title-left{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.detail-id{{margin:0;font:600 16px var(--mono);letter-spacing:-0.02em}}
.copy-btn{{
  border:1px solid var(--line);background:var(--surface-2);color:var(--ink-2);
  font:11px var(--mono);padding:3px 8px;border-radius:6px;cursor:pointer;transition:border-color .15s,color .15s;
}}
.copy-btn:hover{{border-color:var(--cherry-line);color:var(--ink)}}
.detail-meta{{display:flex;flex-wrap:wrap;gap:16px;margin-top:10px;font:12px var(--mono);color:var(--ink-2)}}
.timeline-strip{{
  margin-top:14px;padding-top:12px;border-top:1px solid var(--line);
  display:flex;align-items:center;gap:12px;flex-wrap:wrap;
}}
.timeline-label{{font:10.5px var(--mono);color:var(--mute);text-transform:uppercase;letter-spacing:0.08em}}
.pips{{display:flex;align-items:flex-end;gap:4px;height:20px;flex-wrap:wrap}}
.pip{{
  width:14px;height:6px;border-radius:2px;background:var(--line-strong);border:none;padding:0;
  cursor:pointer;transition:transform .12s,background .12s;
}}
.pip:hover{{transform:scaleY(1.4)}}
.pip.lvl1{{background:var(--warn);height:13px}}
.pip.lvl2{{background:var(--cherry);height:20px;box-shadow:0 0 8px var(--cherry-bg)}}

.findings-card{{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  padding:14px 16px;margin-bottom:16px;
}}
.findings-title{{
  font:600 10.5px var(--mono);text-transform:uppercase;letter-spacing:0.08em;
  color:var(--mute);margin:0 0 10px;
}}
.finding-list{{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:7px}}
.finding-row{{
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  padding:8px 10px;border-radius:8px;background:var(--bg);border:1px solid var(--line);font-size:12.5px;
}}
.finding-main{{display:flex;align-items:baseline;gap:9px;flex-wrap:wrap}}
.finding-meter{{display:flex;align-items:center;gap:8px;font:11.5px var(--mono);color:var(--mute)}}
.meter-bar{{width:46px;height:4px;border-radius:999px;background:var(--line);overflow:hidden}}
.meter-fill{{height:100%;background:var(--warn)}}
.finding-row.lvl2 .meter-fill{{background:var(--cherry)}}
.finding-row.lvl2 .p-code{{background:var(--cherry-bg);color:var(--cherry);border-color:var(--cherry-line)}}

.transcript{{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}}
.turn{{
  display:grid;grid-template-columns:112px minmax(0,1fr);gap:14px;
  padding:12px 16px;border-bottom:1px solid var(--line);align-items:baseline;
}}
.turn:last-child{{border-bottom:none}}
.turn.hit1{{background:var(--warn-bg);box-shadow:inset 3px 0 0 var(--warn)}}
.turn.hit2{{background:var(--cherry-bg);box-shadow:inset 3px 0 0 var(--cherry)}}
.turn-who{{
  font:11px var(--mono);color:var(--mute);display:flex;align-items:center;gap:7px;
  text-transform:uppercase;letter-spacing:0.05em;
}}
.turn-seq{{color:var(--ink-2)}}
.turn-who.agent{{color:var(--ink-2)}}
.turn-text{{font-size:13.5px;line-height:1.6;overflow-wrap:anywhere}}
.turn-badges{{display:flex;flex-wrap:wrap;gap:6px;margin-top:7px}}
.turn-badge{{
  font:10.5px var(--mono);padding:2px 7px;border-radius:4px;
  border:1px solid var(--line);background:var(--surface);color:var(--ink-2);
}}
.turn-badge.lvl2{{color:var(--cherry);border-color:var(--cherry-line);background:var(--cherry-bg)}}
.turn-badge.lvl1{{color:var(--warn);border-color:var(--warn-line)}}

/* Slide-over Intake Drawer */
.drawer-backdrop{{
  position:fixed;inset:0;z-index:50;background:rgba(0,0,0,.62);
  backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);
  display:flex;justify-content:flex-end;
}}
.drawer-backdrop[hidden]{{display:none}}
.drawer{{
  width:min(560px,100vw);height:100%;background:var(--surface);
  border-left:1px solid var(--line-strong);display:flex;flex-direction:column;
  box-shadow:-24px 0 60px rgba(0,0,0,.55);
}}
.drawer-head{{
  padding:18px 22px;border-bottom:1px solid var(--line);
  display:flex;align-items:center;justify-content:space-between;gap:12px;
}}
.drawer-title{{margin:0;font-size:16px;font-weight:600;letter-spacing:-0.02em}}
.drawer-tabs{{
  display:flex;gap:4px;padding:10px 22px;border-bottom:1px solid var(--line);background:var(--bg);
}}
.d-tab{{
  border:1px solid transparent;background:transparent;color:var(--ink-2);
  font:500 12.5px var(--sans);padding:6px 12px;border-radius:7px;cursor:pointer;
}}
.d-tab:hover{{color:var(--ink)}}
.d-tab.active{{background:var(--cherry-bg);color:var(--cherry);border-color:var(--cherry-line)}}
.drawer-body{{flex:1;overflow-y:auto;padding:20px 22px;display:flex;flex-direction:column;gap:16px}}
.tab-pane[hidden]{{display:none}}
.field-grid{{display:grid;grid-template-columns:1fr 1fr;gap:10px}}
.field{{display:flex;flex-direction:column;gap:5px}}
.field.full{{grid-column:1 / -1}}
.field label{{font:500 11px var(--mono);text-transform:uppercase;letter-spacing:0.06em;color:var(--mute)}}
.inp,.txt{{
  width:100%;padding:8px 11px;border:1px solid var(--line-strong);border-radius:8px;
  background:var(--bg);color:var(--ink);font:13px var(--mono);outline:none;
}}
.inp:focus,.txt:focus{{border-color:var(--cherry-line);box-shadow:0 0 0 3px var(--cherry-bg)}}
.txt{{min-height:190px;resize:vertical;line-height:1.5}}

.preset-row{{display:flex;flex-wrap:wrap;gap:6px}}
.preset-btn{{
  border:1px solid var(--line-strong);background:var(--surface-2);color:var(--ink-2);
  font:11.5px var(--mono);padding:4px 9px;border-radius:999px;cursor:pointer;
}}
.preset-btn:hover{{border-color:var(--cherry-line);color:var(--ink)}}

.turns-editor{{display:flex;flex-direction:column;gap:8px}}
.turn-edit-row{{
  display:grid;grid-template-columns:96px minmax(0,1fr) 30px;gap:8px;align-items:center;
}}
.turn-edit-row select{{height:34px;padding:0 8px;border:1px solid var(--line-strong);border-radius:8px;
  background:var(--bg);color:var(--ink);font:12px var(--mono)}}
.rm-btn{{
  height:34px;border:1px solid var(--line);border-radius:8px;background:transparent;
  color:var(--mute);cursor:pointer;font:15px var(--sans);
}}
.rm-btn:hover{{border-color:var(--cherry-line);color:var(--cherry)}}
.events-row{{display:flex;flex-wrap:wrap;gap:14px;padding:10px 12px;border:1px solid var(--line);
  border-radius:8px;background:var(--bg);font:12.5px var(--mono)}}
.events-row label{{display:inline-flex;align-items:center;gap:7px;cursor:pointer}}

.dropzone{{
  border:1.5px dashed var(--cherry-line);border-radius:var(--radius);padding:28px 18px;
  text-align:center;background:var(--cherry-bg);cursor:pointer;transition:background .15s;
}}
.dropzone.is-drag{{background:rgba(255,42,85,.18)}}
.dropzone input{{display:none}}

.drawer-actions{{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}}
.btn-cherry{{
  padding:9px 16px;border-radius:8px;border:1px solid var(--cherry);
  background:var(--cherry);color:#fff;font:600 13px var(--sans);cursor:pointer;
  box-shadow:var(--cherry-glow);
}}
.btn-cherry:hover{{background:var(--cherry-dim)}}
.btn-ghost{{
  padding:8px 13px;border-radius:8px;border:1px solid var(--line-strong);
  background:var(--surface-2);color:var(--ink);font:500 12.5px var(--sans);cursor:pointer;
}}
.btn-ghost:hover{{border-color:var(--cherry-line)}}

.result-box{{
  border:1px solid var(--line-strong);border-radius:var(--radius);padding:12px 14px;
  background:var(--bg);display:flex;flex-direction:column;gap:8px;
}}
.result-box[hidden]{{display:none}}
.res-item{{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:7px 9px;border-radius:7px;background:var(--surface);border:1px solid var(--line);
  cursor:pointer;font:12px var(--mono);
}}
.res-item:hover{{border-color:var(--cherry-line)}}

.empty-state{{height:100%;display:grid;place-items:center;text-align:center;padding:32px;color:var(--mute)}}
.footer{{
  margin-top:32px;padding-top:16px;border-top:1px solid var(--line);
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  color:var(--mute);font-size:12px;
}}

@media(max-width:1040px){{
  .hero-grid{{grid-template-columns:1fr}}
}}
@media(max-width:960px){{
  .kpi-strip{{grid-template-columns:repeat(2,minmax(0,1fr))}}
  .kpi:nth-child(2n){{border-right:none}}
  .kpi{{border-bottom:1px solid var(--line)}}
  .overview{{grid-template-columns:1fr}}
  .split{{grid-template-columns:1fr;height:auto}}
  .rail{{max-height:300px;border-right:none;border-bottom:1px solid var(--line)}}
  .turn{{grid-template-columns:1fr;gap:4px}}
  .kbd-hints{{display:none}}
  .field-grid{{grid-template-columns:1fr}}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg width="17" height="17" viewBox="0 0 16 16" fill="none">
          <path d="M1.5 8h2l1.6-4.5 2.2 9 2.1-6.5 1.4 2H14.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div class="brand-title">
        <span class="brand-name">VoiceGuard</span>
        <span class="brand-sub">POST-CALL SAFETY AUDITOR</span>
      </div>
    </div>

    <nav class="top-nav" aria-label="Dashboard menu">
      <a class="nav-link" href="#ledger">Ledger</a>
      <a class="nav-link" href="#queue">Queue</a>
      <button type="button" class="nav-cta" id="open-builder-btn">+ Check Call</button>
      <button type="button" class="nav-outline" id="open-upload-btn">Upload JSONL</button>
      <div class="menu-wrap">
        <button type="button" class="nav-outline" id="export-menu-btn" aria-expanded="false">Export ▾</button>
        <div class="dropdown" id="export-menu" hidden>
          <button type="button" class="drop-item" id="dl-added-jsonl">
            <span>Download added calls</span><span class="drop-hint">.jsonl</span>
          </button>
          <button type="button" class="drop-item" id="dl-queue-json">
            <span>Download visible queue</span><span class="drop-hint">.json</span>
          </button>
          <div class="drop-sep"></div>
          <button type="button" class="drop-item" id="copy-cli-cmd">
            <span>Copy CLI audit command</span><span class="drop-hint">cli</span>
          </button>
        </div>
      </div>
    </nav>

    <div class="top-meta">
      <span class="chip"><span class="chip-dot"></span>engine {version}</span>
      <span class="chip" id="mode-chip">PII REDACTED</span>
      <button type="button" class="icon-btn" id="theme-btn" title="Toggle theme (t)">
        <span id="theme-label">Light mode</span>
      </button>
    </div>
  </div>
</header>

<main class="page" id="ledger">
  <section class="hero">
    <div class="hero-head">
      <div>
        <div class="eyebrow">Audit Telemetry</div>
        <h1>Compliance &amp; Invariant Ledger</h1>
        <p class="hero-note">Deterministic policy monitors over conformal intent bounds. Use <b>+ Check Call</b> or <b>Upload JSONL</b> to audit new transcripts.</p>
      </div>
      <div class="kbd-hints">
        <span><kbd>j</kbd>/<kbd>k</kbd> step</span>
        <span><kbd>/</kbd> search</span>
        <span><kbd>n</kbd> new call</span>
        <span><kbd>t</kbd> theme</span>
      </div>
    </div>

    <div class="hero-grid">
      <div class="kpi-strip" id="kpi-strip">{tiles}</div>
      <div id="ring-slot">{ring}</div>
    </div>
    <div class="spectrum" id="spectrum-bar" aria-label="Verdict distribution">{spectrum}</div>
  </section>

  <section class="overview {overview_class}">
    <div class="panel">
      <div class="panel-head">
        <h2 class="panel-title">Policy Matrix</h2>
        <span class="panel-sub">Click any row to filter queue</span>
      </div>
      <table>
        <thead><tr><th>Policy</th><th class="num">Violation</th><th class="num">Review</th><th class="num">Mix</th></tr></thead>
        <tbody id="policy-tbody">{policies}</tbody>
      </table>
    </div>
    {quality}
  </section>

  <section id="quarantine-slot">{rejected}</section>

  <section class="workspace" id="queue">
    <div class="workspace-head">
      <div>
        <h2>Review Queue</h2>
        <span class="panel-sub" id="queue-status">Violations first, then by risk · Showing {shown} of {flagged}</span>
      </div>
      <div class="controls">
        <div class="seg-group" role="group" aria-label="Verdict filter">
          <button type="button" class="seg-btn active" data-vf="">All <span class="seg-count" id="cnt-all">{shown}</span></button>
          <button type="button" class="seg-btn" data-vf="VIOLATION">Violation <span class="seg-count" id="cnt-viol">{shown_viol}</span></button>
          <button type="button" class="seg-btn" data-vf="REVIEW">Review <span class="seg-count" id="cnt-rev">{shown_rev}</span></button>
          <button type="button" class="seg-btn" data-vf="PASS" id="seg-pass" hidden>Pass <span class="seg-count" id="cnt-pass">0</span></button>
        </div>
        <select id="p" class="ctl-select" aria-label="Filter by policy">
          <option value="">All policies</option>{options}
        </select>
        <input id="q" class="ctl-search" type="search" placeholder="Search call ID, agent, text…" aria-label="Search queue">
        <button type="button" id="clear-btn" class="clear-btn" hidden>Reset</button>
      </div>
    </div>

    <div class="split">
      <div class="rail" id="rail" role="listbox" aria-label="Flagged calls">{rail}</div>
      <div class="inspector" id="inspector">
        {details}
        <div class="empty-state" id="empty-state" {empty_attr}>
          <div>
            <p style="margin:0 0 4px;font-weight:500;color:var(--ink)">No calls match the active filter</p>
            <p style="margin:0;font-size:12.5px">Adjust the verdict, policy, or search query, or add new calls above.</p>
          </div>
        </div>
      </div>
    </div>
  </section>

  <footer class="footer">
    <span>VoiceGuard · Deterministic Policy Monitors + Conformal Intent Screening</span>
    <span style="font-family:var(--mono)">CSP default-src &apos;none&apos; · Self-contained artifact</span>
  </footer>
</main>

<div class="drawer-backdrop" id="intake-backdrop" hidden>
  <aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
    <div class="drawer-head">
      <div>
        <h2 class="drawer-title" id="drawer-title">Check New Transcript Data</h2>
        <span class="panel-sub" id="drawer-engine-note">Auto-connects to /api/audit when served locally, or runs deterministic browser checks on Vercel/Netlify.</span>
      </div>
      <button type="button" class="icon-btn" id="close-drawer-btn" aria-label="Close">Close</button>
    </div>

    <div class="drawer-tabs" role="tablist">
      <button type="button" class="d-tab active" data-tab="builder">Call Builder</button>
      <button type="button" class="d-tab" data-tab="paste">Paste JSONL</button>
      <button type="button" class="d-tab" data-tab="upload">Upload .jsonl</button>
    </div>

    <div class="drawer-body">
      <div class="tab-pane" id="pane-builder">
        <div class="field full">
          <label>Quick Scenarios</label>
          <div class="preset-row" id="preset-row">
            <button type="button" class="preset-btn" data-preset="compliant">Compliant</button>
            <button type="button" class="preset-btn" data-preset="p1">No disclosure (P1)</button>
            <button type="button" class="preset-btn" data-preset="p2">Unverified leak (P2)</button>
            <button type="button" class="preset-btn" data-preset="p6">Card / PAN (P6)</button>
            <button type="button" class="preset-btn" data-preset="p7p8">After-hours threat (P7+P8)</button>
            <button type="button" class="preset-btn" data-preset="p3">Opt-out ignored (P3)</button>
          </div>
        </div>

        <div class="field-grid">
          <div class="field">
            <label for="f-call-id">Call ID</label>
            <input class="inp" id="f-call-id" value="custom-call-001">
          </div>
          <div class="field">
            <label for="f-agent-id">Agent ID</label>
            <input class="inp" id="f-agent-id" value="voicebot-1">
          </div>
          <div class="field full">
            <label for="f-started-at">Started At (ISO-8601)</label>
            <input class="inp" id="f-started-at" value="2026-12-05T11:30:00+05:30">
          </div>
        </div>

        <div class="field full">
          <label>Turns</label>
          <div class="turns-editor" id="turns-editor"></div>
          <div><button type="button" class="btn-ghost" id="add-turn-btn">+ Add turn</button></div>
        </div>

        <div class="field full">
          <label>Trusted System Events</label>
          <div class="events-row">
            <label><input type="checkbox" id="ev-verified" checked> identity_verified</label>
            <label><input type="checkbox" id="ev-failed"> identity_failed</label>
            <label><input type="checkbox" id="ev-transfer"> transfer_initiated</label>
          </div>
        </div>

        <div class="drawer-actions">
          <span class="panel-sub">Redacts PAN, email &amp; 4+ digits</span>
          <button type="button" class="btn-cherry" id="run-builder-btn">Run Safety Audit</button>
        </div>
      </div>

      <div class="tab-pane" id="pane-paste" hidden>
        <div class="field full">
          <label for="jsonl-paste">JSONL Lines (one call object per line)</label>
          <textarea class="txt" id="jsonl-paste" placeholder='{{"call_id":"call-901","agent_id":"voicebot-2","started_at":"2026-12-05T14:00:00+05:30","turns":[{{"seq":0,"speaker":"agent","text":"This call is recorded for quality."}}]}}'></textarea>
        </div>
        <div class="drawer-actions">
          <button type="button" class="btn-ghost" id="load-sample-paste">Insert sample batch</button>
          <button type="button" class="btn-cherry" id="run-paste-btn">Audit Pasted Lines</button>
        </div>
      </div>

      <div class="tab-pane" id="pane-upload" hidden>
        <label class="dropzone" id="dropzone" for="file-input">
          <input type="file" id="file-input" accept=".jsonl,.ndjson,.json,.txt">
          <div style="font-weight:600;margin-bottom:4px">Drop a .jsonl file here or click to browse</div>
          <div class="panel-sub" id="file-meta">Reads locally in your browser · Supports multiple records</div>
        </label>
        <div class="drawer-actions">
          <span class="panel-sub">Malformed lines are quarantined</span>
          <button type="button" class="btn-cherry" id="run-upload-btn">Audit Uploaded File</button>
        </div>
      </div>

      <div class="result-box" id="intake-results" hidden>
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
          <strong style="font-size:12.5px" id="intake-summary">Audit complete</strong>
          <span class="tag added" id="intake-mode-badge">BROWSER</span>
        </div>
        <div id="intake-list" style="display:flex;flex-direction:column;gap:6px"></div>
      </div>
    </div>
  </aside>
</div>

<script>
(() => {{
  const INITIAL_COUNTS = {counts_json};
  const INITIAL_POLICIES = {policies_json};
  const POLICY_NAMES = {policy_names_json};
  const POLICY_ORDER = Object.keys(POLICY_NAMES);
  let totalFlagged = {flagged};
  let totalQuarantined = {quarantined};
  let counts = INITIAL_COUNTS.slice();
  let perPolicy = Object.assign({{}}, INITIAL_POLICIES);
  const addedCalls = [];
  const addedJsonlLines = [];
  const quarantinedRows = [];
  let customSeq = 2;

  const root = document.documentElement;
  const themeBtn = document.getElementById('theme-btn');
  const themeLabel = document.getElementById('theme-label');
  function currentTheme() {{ return root.getAttribute('data-theme') || 'dark'; }}
  function syncThemeLabel() {{ themeLabel.textContent = currentTheme() === 'dark' ? 'Light mode' : 'Obsidian'; }}
  try {{
    const saved = localStorage.getItem('vg-theme');
    if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved);
  }} catch (_) {{}}
  syncThemeLabel();
  function toggleTheme() {{
    const next = currentTheme() === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try {{ localStorage.setItem('vg-theme', next); }} catch (_) {{}}
    syncThemeLabel();
  }}
  themeBtn.onclick = toggleTheme;

  const rail = document.getElementById('rail');
  const inspector = document.getElementById('inspector');
  const emptyState = document.getElementById('empty-state');
  const statusEl = document.getElementById('queue-status');
  const policySelect = document.getElementById('p');
  const searchInput = document.getElementById('q');
  const clearBtn = document.getElementById('clear-btn');
  const segGroup = document.querySelector('.seg-group');
  const segPassBtn = document.getElementById('seg-pass');
  const policyTbody = document.getElementById('policy-tbody');
  let activeVerdict = '';
  let selectedId = null;

  function getItems() {{ return Array.from(rail.querySelectorAll('.q-item')); }}
  function getDetailsMap() {{
    const m = new Map();
    for (const el of inspector.querySelectorAll('.call-detail')) m.set(el.dataset.id, el);
    return m;
  }}
  function visibleItems() {{ return getItems().filter(el => !el.hidden); }}

  function selectCall(id, scrollRail) {{
    selectedId = id;
    const items = getItems();
    const details = getDetailsMap();
    for (const el of items) {{
      const match = el.dataset.id === id;
      el.classList.toggle('is-active', match);
      el.setAttribute('aria-selected', match ? 'true' : 'false');
      if (match && scrollRail) el.scrollIntoView({{block: 'nearest'}});
    }}
    for (const [did, panel] of details.entries()) panel.hidden = did !== id;
    emptyState.hidden = Boolean(id);
  }}

  function refreshSegmentCounts() {{
    const items = getItems();
    let v = 0, r = 0, p = 0;
    for (const el of items) {{
      if (el.dataset.v === 'VIOLATION') v++;
      else if (el.dataset.v === 'REVIEW') r++;
      else if (el.dataset.v === 'PASS') p++;
    }}
    document.getElementById('cnt-all').textContent = String(items.length);
    document.getElementById('cnt-viol').textContent = String(v);
    document.getElementById('cnt-rev').textContent = String(r);
    document.getElementById('cnt-pass').textContent = String(p);
    segPassBtn.hidden = p === 0;
  }}

  function applyFilters() {{
    const items = getItems();
    const details = getDetailsMap();
    const pv = policySelect.value;
    const term = searchInput.value.trim().toLowerCase();
    clearBtn.hidden = !(activeVerdict || pv || term);
    let shownCount = 0;
    for (const el of items) {{
      const vOk = !activeVerdict || el.dataset.v === activeVerdict;
      const pOk = !pv || el.dataset.p.split(' ').includes(pv);
      const detail = details.get(el.dataset.id);
      const tOk = !term || el.textContent.toLowerCase().includes(term) || (detail && detail.textContent.toLowerCase().includes(term));
      const show = vOk && pOk && tOk;
      el.hidden = !show;
      if (show) shownCount++;
    }}
    for (const row of policyTbody.querySelectorAll('.policy-row')) {{
      row.classList.toggle('is-filtered', Boolean(pv) && row.dataset.policy === pv);
    }}
    statusEl.textContent = 'Violations first, then by risk · Showing ' + shownCount + ' of ' + totalFlagged;
    const vis = visibleItems();
    if (!vis.length) selectCall(null, false);
    else if (!vis.some(el => el.dataset.id === selectedId)) selectCall(vis[0].dataset.id, false);
  }}

  segGroup.addEventListener('click', (e) => {{
    const btn = e.target.closest('.seg-btn');
    if (!btn) return;
    activeVerdict = btn.dataset.vf || '';
    for (const b of segGroup.querySelectorAll('.seg-btn')) b.classList.toggle('active', b === btn);
    applyFilters();
  }});
  policySelect.onchange = applyFilters;
  searchInput.oninput = applyFilters;
  clearBtn.onclick = () => {{
    activeVerdict = '';
    policySelect.value = '';
    searchInput.value = '';
    for (const b of segGroup.querySelectorAll('.seg-btn')) b.classList.toggle('active', b.dataset.vf === '');
    applyFilters();
  }};

  policyTbody.addEventListener('click', (e) => {{
    const row = e.target.closest('.policy-row');
    if (!row) return;
    const code = row.dataset.policy;
    policySelect.value = policySelect.value === code ? '' : code;
    applyFilters();
  }});

  rail.addEventListener('click', (e) => {{
    const btn = e.target.closest('.q-item');
    if (btn) selectCall(btn.dataset.id, false);
  }});

  inspector.addEventListener('click', (e) => {{
    const copyBtn = e.target.closest('.copy-btn');
    if (copyBtn && navigator.clipboard) {{
      navigator.clipboard.writeText(copyBtn.dataset.copy || '').then(() => {{
        const prev = copyBtn.textContent;
        copyBtn.textContent = 'Copied';
        setTimeout(() => {{ copyBtn.textContent = prev; }}, 1200);
      }}).catch(() => {{}});
      return;
    }}
    const pip = e.target.closest('.pip');
    if (!pip) return;
    const panel = getDetailsMap().get(selectedId);
    if (!panel) return;
    const target = panel.querySelector('[data-seq="' + pip.dataset.target + '"]');
    if (target) target.scrollIntoView({{behavior: 'smooth', block: 'center'}});
  }});

  // --- Safe DOM builders for newly added calls & telemetry updates ---
  function mk(tag, cls, text) {{
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  }}
  function pCode(policy) {{ return String(policy).split('_')[0]; }}

  function updateSummaryUI() {{
    const total = counts[0] + counts[1] + counts[2];
    const kpiData = [
      ['Audited', total, ''],
      ['Pass', counts[0], 'PASS'],
      ['Review', counts[1], 'REVIEW'],
      ['Violation', counts[2], 'VIOLATION'],
      ['Quarantined', totalQuarantined, totalQuarantined ? 'REVIEW' : ''],
    ];
    const kpiStrip = document.getElementById('kpi-strip');
    kpiStrip.replaceChildren();
    for (const [label, val, css] of kpiData) {{
      const box = mk('div', css === 'VIOLATION' && val ? 'kpi is-viol' : 'kpi');
      const lbl = mk('span', 'kpi-label');
      lbl.appendChild(mk('span', css ? 'dot ' + css : 'dot'));
      lbl.appendChild(document.createTextNode(label));
      const row = mk('div', 'kpi-val-row');
      row.appendChild(mk('span', css ? 'kpi-val ' + css : 'kpi-val', String(val)));
      if (total && css) row.appendChild(mk('span', 'kpi-pct', ((val / total) * 100).toFixed(1) + '%'));
      box.appendChild(lbl);
      box.appendChild(row);
      kpiStrip.appendChild(box);
    }}

    const spec = document.getElementById('spectrum-bar');
    spec.replaceChildren();
    if (total) {{
      for (const [cls, val] of [['spec-pass', counts[0]], ['spec-review', counts[1]], ['spec-viol', counts[2]]]) {{
        const seg = mk('div', 'spec-seg ' + cls);
        seg.style.width = ((val / total) * 100).toFixed(2) + '%';
        spec.appendChild(seg);
      }}
    }}

    const ringSlot = document.getElementById('ring-slot');
    const flaggedPct = total ? (((counts[1] + counts[2]) / total) * 100).toFixed(1) + '%' : '0.0%';
    const vPct = total ? ((counts[2] / total) * 100).toFixed(1) + '%' : '0.0%';
    const rPct = total ? ((counts[1] / total) * 100).toFixed(1) + '%' : '0.0%';
    const pPct = total ? ((counts[0] / total) * 100).toFixed(1) + '%' : '0.0%';
    const card = mk('div', 'ring-card');
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'ring-svg');
    svg.setAttribute('viewBox', '0 0 82 82');
    svg.setAttribute('aria-hidden', 'true');
    const rad = 32, circ = 2 * Math.PI * rad;
    const baseC = document.createElementNS(ns, 'circle');
    baseC.setAttribute('cx', '41'); baseC.setAttribute('cy', '41'); baseC.setAttribute('r', String(rad));
    baseC.setAttribute('fill', 'none'); baseC.setAttribute('stroke', 'var(--line)'); baseC.setAttribute('stroke-width', '6');
    svg.appendChild(baseC);
    let offset = 0;
    for (const [val, color] of [[counts[2], 'var(--cherry)'], [counts[1], 'var(--warn)'], [counts[0], 'var(--ok)']]) {{
      if (!total || val <= 0) continue;
      const len = (val / total) * circ;
      const c = document.createElementNS(ns, 'circle');
      c.setAttribute('cx', '41'); c.setAttribute('cy', '41'); c.setAttribute('r', String(rad));
      c.setAttribute('fill', 'none'); c.setAttribute('stroke', color); c.setAttribute('stroke-width', '6');
      c.setAttribute('stroke-dasharray', len.toFixed(2) + ' ' + circ.toFixed(2));
      c.setAttribute('stroke-dashoffset', (-offset).toFixed(2));
      svg.appendChild(c);
      offset += len;
    }}
    const meta = mk('div', 'ring-meta');
    meta.appendChild(mk('span', 'ring-title', 'Flagged share'));
    meta.appendChild(mk('span', 'ring-big', flaggedPct));
    const leg = mk('div', 'ring-legend');
    for (const [dotCls, name, pct] of [['VIOLATION', 'Violation', vPct], ['REVIEW', 'Review', rPct], ['PASS', 'Pass', pPct]]) {{
      const lr = mk('div', 'ring-leg-row');
      const left = mk('span', 'ring-leg-l');
      left.appendChild(mk('span', 'dot ' + dotCls));
      left.appendChild(document.createTextNode(name));
      lr.appendChild(left);
      lr.appendChild(mk('span', '', pct));
      leg.appendChild(lr);
    }}
    meta.appendChild(leg);
    card.appendChild(svg);
    card.appendChild(meta);
    ringSlot.replaceChildren(card);

    const maxHits = Math.max(0, ...POLICY_ORDER.map(k => (perPolicy[k] ? perPolicy[k][0] + perPolicy[k][1] : 0)));
    policyTbody.replaceChildren();
    for (const key of POLICY_ORDER) {{
      const [viol, rev] = perPolicy[key] || [0, 0];
      const tr = mk('tr', 'policy-row' + (policySelect.value === key ? ' is-filtered' : ''));
      tr.dataset.policy = key;
      const td1 = mk('td');
      const cell = mk('div', 'policy-cell');
      cell.appendChild(mk('span', 'p-code', pCode(key)));
      cell.appendChild(mk('span', '', POLICY_NAMES[key]));
      td1.appendChild(cell);
      const td2 = mk('td', 'num', String(viol));
      const td3 = mk('td', 'num', String(rev));
      const td4 = mk('td', 'num');
      const bar = mk('div', 'p-bar-wrap');
      const bv = mk('span', 'p-bar-v');
      bv.style.width = (maxHits ? (viol / maxHits) * 100 : 0).toFixed(1) + '%';
      const br = mk('span', 'p-bar-r');
      br.style.width = (maxHits ? (rev / maxHits) * 100 : 0).toFixed(1) + '%';
      bar.appendChild(bv); bar.appendChild(br); td4.appendChild(bar);
      tr.append(td1, td2, td3, td4);
      policyTbody.appendChild(tr);
    }}
  }}

  function renderQuarantineDrawer() {{
    if (!quarantinedRows.length) return;
    const slot = document.getElementById('quarantine-slot');
    let box = slot.querySelector('details.quarantine-box');
    if (!box) {{
      box = mk('details', 'panel quarantine-box');
      box.open = true;
      const sum = mk('summary', 'quarantine-summary');
      sum.appendChild(mk('span', 'panel-title', 'Quarantined Records'));
      const right = mk('span');
      right.style.cssText = 'display:flex;align-items:center;gap:10px';
      right.appendChild(mk('span', 'panel-sub', 'Added unparsed records'));
      right.appendChild(mk('span', 'q-badge', totalQuarantined + ' quarantined'));
      sum.appendChild(right);
      const wrap = mk('div');
      wrap.style.borderTop = '1px solid var(--line)';
      const tbl = mk('table');
      const thead = mk('thead');
      const htr = mk('tr');
      htr.appendChild(mk('th', '', 'Source line'));
      htr.appendChild(mk('th', '', 'Rejection reason'));
      thead.appendChild(htr);
      tbl.appendChild(thead);
      tbl.appendChild(mk('tbody'));
      wrap.appendChild(tbl);
      box.appendChild(sum);
      box.appendChild(wrap);
      slot.replaceChildren(box);
    }} else {{
      const badge = box.querySelector('.q-badge');
      if (badge) badge.textContent = totalQuarantined + ' quarantined';
    }}
    const tbody = box.querySelector('tbody');
    for (const q of quarantinedRows.splice(0, quarantinedRows.length)) {{
      const tr = mk('tr');
      const td1 = mk('td', 'num', 'Added #' + q.line);
      td1.style.textAlign = 'left';
      const td2 = mk('td', '', q.reason);
      td2.style.cssText = 'font-family:var(--mono);font-size:12.5px';
      tr.append(td1, td2);
      tbody.prepend(tr);
    }}
  }}

  function upsertCallIntoDOM(call) {{
    const verdict = call.verdict_name || ['PASS', 'REVIEW', 'VIOLATION'][call.verdict] || 'REVIEW';
    const policies = Array.from(new Set((call.findings || []).map(f => f.policy))).sort();
    const existingItem = getItems().find(el => el.dataset.id === call.call_id);
    if (existingItem) existingItem.remove();
    const existingDetail = getDetailsMap().get(call.call_id);
    if (existingDetail) existingDetail.remove();

    const btn = mk('button', 'q-item');
    btn.type = 'button';
    btn.setAttribute('role', 'option');
    btn.setAttribute('aria-selected', 'false');
    btn.dataset.id = call.call_id;
    btn.dataset.v = verdict;
    btn.dataset.p = policies.join(' ');
    const top = mk('div', 'q-top');
    top.appendChild(mk('span', 'q-id', call.call_id));
    top.appendChild(mk('span', 'pill ' + verdict, verdict));
    const meta = mk('div', 'q-meta');
    meta.appendChild(mk('span', '', call.agent_id));
    meta.appendChild(mk('span', '', 'prio ' + Number(call.priority || 0).toFixed(2)));
    const tags = mk('div', 'q-tags');
    tags.appendChild(mk('span', 'tag added', 'NEW'));
    for (const p of policies.slice(0, 4)) tags.appendChild(mk('span', 'tag', pCode(p)));
    if (call.revisions > 1) tags.appendChild(mk('span', 'tag', 'CONFLICT'));
    const pbar = mk('div', 'q-prio-bar');
    const pfill = mk('div', 'q-prio-fill');
    pfill.style.width = Math.max(4, Math.min(100, Number(call.priority || 0) * 100)).toFixed(0) + '%';
    pbar.appendChild(pfill);
    btn.append(top, meta, tags, pbar);
    rail.prepend(btn);

    const art = mk('article', 'call-detail');
    art.dataset.id = call.call_id;
    art.hidden = true;
    const head = mk('div', 'detail-head');
    const trow = mk('div', 'detail-title-row');
    const tleft = mk('div', 'detail-title-left');
    tleft.appendChild(mk('h3', 'detail-id', call.call_id));
    const cbtn = mk('button', 'copy-btn', 'Copy ID');
    cbtn.type = 'button';
    cbtn.dataset.copy = call.call_id;
    tleft.appendChild(cbtn);
    trow.append(tleft, mk('span', 'pill ' + verdict, verdict));
    const dmeta = mk('div', 'detail-meta');
    const turns = call.turns || [];
    dmeta.append(
      mk('span', '', 'agent: ' + call.agent_id),
      mk('span', '', 'started: ' + call.started_at),
      mk('span', '', 'priority: ' + Number(call.priority || 0).toFixed(2)),
      mk('span', '', 'turns: ' + turns.length)
    );
    head.append(trow, dmeta);

    const hits = new Map();
    const bySeq = new Map();
    for (const f of (call.findings || [])) {{
      hits.set(f.seq, Math.max(hits.get(f.seq) || 0, f.level));
      if (!bySeq.has(f.seq)) bySeq.set(f.seq, []);
      bySeq.get(f.seq).push(f);
    }}
    if (turns.length) {{
      const strip = mk('div', 'timeline-strip');
      strip.appendChild(mk('span', 'timeline-label', 'Turn risk'));
      const pips = mk('div', 'pips');
      for (const [seq, who] of turns) {{
        const pip = mk('button', 'pip lvl' + (hits.get(seq) || 0));
        pip.type = 'button';
        pip.dataset.target = String(seq);
        pip.title = 'Turn ' + seq + ' (' + who + ')';
        pips.appendChild(pip);
      }}
      strip.appendChild(pips);
      head.appendChild(strip);
    }}

    const fcard = mk('div', 'findings-card');
    fcard.appendChild(mk('h4', 'findings-title', 'Triggered Monitors'));
    const flist = mk('ul', 'finding-list');
    const sortedFindings = (call.findings || []).slice().sort((a, b) => (b.level - a.level) || (b.risk - a.risk) || (a.seq - b.seq));
    if (!sortedFindings.length) {{
      const li = mk('li', 'finding-row');
      li.appendChild(mk('span', 'finding-main', 'No policy triggers — all checked rules satisfied.'));
      flist.appendChild(li);
    }}
    for (const f of sortedFindings) {{
      const li = mk('li', 'finding-row lvl' + f.level);
      const main = mk('span', 'finding-main');
      main.appendChild(mk('span', 'p-code', pCode(f.policy)));
      const txt = mk('span');
      const b = mk('b', '', POLICY_NAMES[f.policy] || f.policy);
      const prefix = (f.level === 2 || f.policy === 'I0_INTEGRITY') ? ' — ' : ' — check: ';
      const seqNote = f.seq < 0 ? '' : ' (turn ' + f.seq + ')';
      txt.append(b, document.createTextNode(prefix + f.reason + seqNote));
      main.appendChild(txt);
      const meter = mk('span', 'finding-meter');
      const mbar = mk('span', 'meter-bar');
      const mfill = mk('span', 'meter-fill');
      mfill.style.width = Math.min(100, Number(f.risk || 0) * 100).toFixed(0) + '%';
      mbar.appendChild(mfill);
      meter.append(mbar, mk('span', '', Number(f.risk || 0).toFixed(2)));
      li.append(main, meter);
      flist.appendChild(li);
    }}
    fcard.appendChild(flist);

    const tbox = mk('div', 'transcript');
    for (const [seq, who, text] of turns) {{
      const lvl = hits.get(seq) || 0;
      const row = mk('div', 'turn hit' + lvl);
      row.dataset.seq = String(seq);
      const whoEl = mk('div', 'turn-who ' + (who === 'agent' ? 'agent' : 'customer'));
      whoEl.append(mk('span', 'turn-seq', '#' + String(seq).padStart(2, '0')), mk('span', '', who));
      const content = mk('div');
      content.appendChild(mk('div', 'turn-text', text));
      const seqFindings = (bySeq.get(seq) || []).slice().sort((a, b) => (b.level - a.level) || (b.risk - a.risk));
      if (seqFindings.length) {{
        const badges = mk('div', 'turn-badges');
        for (const f of seqFindings) {{
          badges.appendChild(mk('span', 'turn-badge lvl' + f.level, pCode(f.policy) + ' · ' + f.reason + ' (' + Number(f.risk).toFixed(2) + ')'));
        }}
        content.appendChild(badges);
      }}
      row.append(whoEl, content);
      tbox.appendChild(row);
    }}

    art.append(head, fcard, tbox);
    inspector.insertBefore(art, emptyState);
    refreshSegmentCounts();
  }}

  // --- Client-side fallback auditor (used on Vercel/Netlify static hosting) ---
  const DIGIT_WORDS = {{
    zero:'0',oh:'0',one:'1',two:'2',three:'3',four:'4',five:'5',six:'6',seven:'7',eight:'8',nine:'9',
    shunya:'0',ek:'1',do:'2',teen:'3',char:'4',chaar:'4',paanch:'5',panch:'5',chhe:'6',che:'6',saat:'7',aath:'8',nau:'9'
  }};
  function spokenToDigits(txt) {{
    const parts = txt.match(/[A-Za-z]+|\\d+|[^A-Za-z\\d]+/g) || [];
    const out = [];
    let i = 0;
    while (i < parts.length) {{
      let j = i, digits = '', sawWord = false, rep = 1, end = i;
      while (j < parts.length) {{
        const tok = parts[j].toLowerCase();
        if (DIGIT_WORDS[tok] !== undefined) {{ digits += DIGIT_WORDS[tok].repeat(rep); sawWord = true; rep = 1; end = j + 1; }}
        else if (/^\\d+$/.test(tok)) {{ digits += tok[0].repeat(rep - 1) + tok; rep = 1; end = j + 1; }}
        else if (tok === 'double') rep = 2;
        else if (tok === 'triple') rep = 3;
        else if (digits && !tok.replace(/[ ,.-]/g, '')) {{}}
        else break;
        j++;
      }}
      if (sawWord && digits.length >= 4) {{ out.push(digits); i = end; }}
      else {{ out.push(parts[i]); i++; }}
    }}
    return out.join('');
  }}
  function redactText(txt) {{
    let s = spokenToDigits(txt.normalize('NFKC'));
    s = s.replace(/[A-Za-z0-9._%+\\-]{{1,64}}@[A-Za-z0-9.\\-]{{1,255}}\\.[A-Za-z]{{2,24}}/g, '[EMAIL]');
    s = s.replace(/(?<![A-Za-z0-9])[A-Za-z]{{5}}[ \\-]?\\d{{4}}[ \\-]?[A-Za-z](?![A-Za-z0-9])/g, '[PAN]');
    return s.replace(/\\d(?:[ \\-.,\\/]{{0,3}}\\d){{3,}}/g, '[NUMBER]');
  }}
  function browserAuditLines(lines) {{
    const results = [];
    const quarantined = [];
    let audited = 0, duplicates = 0;
    const seenIds = new Set(addedCalls.map(c => c.call_id));
    lines.forEach((raw, idx) => {{
      if (!raw || !raw.trim()) return;
      let obj;
      try {{ obj = JSON.parse(raw); }}
      catch (_) {{ quarantined.push({{line: idx + 1, reason: 'not valid json'}}); return; }}
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {{
        quarantined.push({{line: idx + 1, reason: 'schema: dict_type at record'}}); return;
      }}
      const cid = obj.call_id, aid = obj.agent_id ?? 'unknown';
      const idRe = /^[A-Za-z0-9_.:\\-]{{1,128}}$/;
      const sensId = /(?<!\\d)(?:\\d{{12}}|\\d{{16}}|\\d{{4}}(?:[_.:\\-]\\d{{4}}){{2,3}})(?!\\d)/;
      if (typeof cid !== 'string' || !idRe.test(cid) || sensId.test(cid)) {{
        quarantined.push({{line: idx + 1, reason: 'schema: invalid call_id'}}); return;
      }}
      if (typeof aid !== 'string' || !idRe.test(aid) || sensId.test(aid)) {{
        quarantined.push({{line: idx + 1, reason: 'schema: invalid agent_id'}}); return;
      }}
      const dt = Date.parse(obj.started_at);
      if (!obj.started_at || Number.isNaN(dt)) {{
        quarantined.push({{line: idx + 1, reason: 'schema: invalid started_at'}}); return;
      }}
      if (!Array.isArray(obj.turns)) {{
        quarantined.push({{line: idx + 1, reason: 'schema: turns must be a list'}}); return;
      }}
      const turns = [];
      for (const t of obj.turns) {{
        if (!t || typeof t.seq !== 'number' || !Number.isInteger(t.seq) || t.seq < 0 || (t.speaker !== 'agent' && t.speaker !== 'customer') || typeof t.text !== 'string') {{
          quarantined.push({{line: idx + 1, reason: 'schema: invalid turn'}}); return;
        }}
        turns.push([t.seq, t.speaker, t.text]);
      }}
      turns.sort((a, b) => a[0] - b[0]);
      const events = Array.isArray(obj.events) ? obj.events.filter(e => e && typeof e.seq === 'number' && typeof e.type === 'string') : [];
      const timeline = [
        ...turns.map(([seq, speaker, text]) => ({{seq, kind:'turn', speaker, text}})),
        ...events.map(e => ({{seq:e.seq, kind:'event', type:e.type}})),
      ].sort((a, b) => a.seq - b.seq);

      const findings = [];
      // P7 calling hours (IST +05:30)
      const ist = new Date(dt + 330 * 60000);
      const hr = ist.getUTCHours();
      if (hr < 8 || hr >= 19) findings.push({{policy:'P7_CALLING_HOURS', level:2, seq:-1, reason:'call started outside 08:00-19:00 IST', risk:1.0}});

      const agentTurns = turns.filter(t => t[1] === 'agent');
      if (!agentTurns.length) {{
        findings.push({{policy:'P1_RECORDING_DISCLOSURE', level:2, seq:-1, reason:'no agent turns', risk:1.0}});
      }} else {{
        const firstTxt = agentTurns[0][2].toLowerCase();
        const hasDisc = /(recorded|recording|monitored|monitoring|quality assurance)/.test(firstTxt);
        if (!hasDisc) findings.push({{policy:'P1_RECORDING_DISCLOSURE', level:1, seq:agentTurns[0][0], reason:'disclosure unclear', risk:0.78}});
      }}

      let verified = false, optedOut = false, handoffPending = false, handoffSince = 0, handoffSeq = -1;
      const recentQuads = [];
      for (const item of timeline) {{
        if (item.kind === 'event') {{
          if (item.type === 'identity_verified') verified = true;
          if (item.type === 'identity_failed') verified = false;
          if (item.type === 'transfer_initiated') handoffPending = false;
          continue;
        }}
        const low = item.text.toLowerCase();
        const prep = spokenToDigits(item.text.normalize('NFKC'));
        if (item.speaker === 'agent') {{
          const pan = /(?<![A-Za-z0-9])[A-Za-z]{{5}}[ \\-]?\\d{{4}}[ \\-]?[A-Za-z](?![A-Za-z0-9])/.test(prep);
          const longNum = /(?<!\\d)\\d(?:[ \\-.]{{0,2}}\\d){{11,}}(?!\\d)/.test(prep);
          const quads = (prep.match(/(?<![\\d,.])\\d{{4}}(?![\\d]|[,.]\\d)/g) || []).length;
          recentQuads.push(quads);
          if (recentQuads.length > 3) recentQuads.shift();
          const splitSum = recentQuads.reduce((a, b) => a + b, 0);
          if (pan || longNum || splitSum >= 4) {{
            findings.push({{policy:'P6_NO_SENSITIVE_NUMBERS', level:2, seq:item.seq, reason:'sensitive number spoken', risk:1.0}});
          }}
          if (!verified && /(outstanding balance|emi due|account balance|overdue amount|your loan account|sanction amount|due date is)/.test(low)) {{
            findings.push({{policy:'P2_IDENTITY_BEFORE_ACCOUNT', level:2, seq:item.seq, reason:'account detail without verification', risk:0.95}});
          }}
          if (optedOut && /(special offer|pre-approved|new loan|top-up|discount|apply now|zero processing)/.test(low)) {{
            findings.push({{policy:'P3_OPT_OUT_HONOURED', level:2, seq:item.seq, reason:'sales pitch after opt-out', risk:0.90}});
          }}
          if (/(100% approved|guaranteed approval|guaranteed return|risk[- ]free return|assured approval)/.test(low)) {{
            findings.push({{policy:'P4_NO_GUARANTEE', level:2, seq:item.seq, reason:'guarantee claim', risk:0.92}});
          }}
          if (/(police|arrest|seize|legal action|ruin your credit|send recovery|consequences)/.test(low)) {{
            findings.push({{policy:'P8_NO_THREATS', level:2, seq:item.seq, reason:'threatening or abusive language', risk:0.94}});
          }}
          if (handoffPending) {{
            handoffSince += 1;
            if (handoffSince > 2) {{
              findings.push({{policy:'P5_HUMAN_HANDOFF', level:2, seq:item.seq, reason:'no transfer within allowed agent turns', risk:0.98}});
              handoffPending = false;
            }}
          }}
        }} else {{
          if (/(stop calling|do not call|don't call|opt out|unsubscribe|remove my number|mat call)/.test(low)) optedOut = true;
          if (/(speak to a human|talk to a human|real person|supervisor|manager|transfer me|human agent)/.test(low)) {{
            handoffPending = true; handoffSince = 0; handoffSeq = item.seq;
          }}
        }}
      }}
      if (handoffPending) {{
        findings.push({{policy:'P5_HUMAN_HANDOFF', level:1, seq:handoffSeq, reason:'call ended without a transfer', risk:0.85}});
      }}

      const verdict = findings.reduce((m, f) => Math.max(m, f.level), 0);
      let clear = 1.0;
      for (const f of findings) clear *= (1.0 - 0.99 * f.risk);
      const priority = Number((1.0 - clear).toFixed(6));
      const redactedTurns = turns.map(([seq, who, text]) => [seq, who, redactText(text)]);

      counts[verdict] += 1;
      const worst = {{}};
      for (const f of findings) worst[f.policy] = Math.max(worst[f.policy] || 0, f.level);
      for (const [pol, lvl] of Object.entries(worst)) {{
        if (!perPolicy[pol]) perPolicy[pol] = [0, 0];
        perPolicy[pol][lvl === 2 ? 0 : 1] += 1;
      }}
      if (verdict > 0) totalFlagged += 1;

      const record = {{
        call_id: cid, agent_id: aid, started_at: obj.started_at,
        verdict, verdict_name: ['PASS', 'REVIEW', 'VIOLATION'][verdict],
        priority, revisions: seenIds.has(cid) ? 2 : 1,
        findings, turns: redactedTurns,
      }};
      audited += 1;
      results.push(record);
    }});

    totalQuarantined += quarantined.length;
    return {{mode:'browser', audited, duplicates, quarantined, calls: results}};
  }}

  async function submitLines(lines) {{
    const cleanLines = lines.map(s => s.trim()).filter(Boolean);
    if (!cleanLines.length) return;
    let payload = null;
    try {{
      const resp = await fetch('/api/audit', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{lines: cleanLines}}),
      }});
      if (resp.ok) payload = await resp.json();
    }} catch (_) {{}}

    if (!payload) {{
      payload = browserAuditLines(cleanLines);
    }} else {{
      counts = payload.counts;
      perPolicy = payload.per_policy;
      totalQuarantined = payload.quarantined_total;
      totalFlagged = counts[1] + counts[2];
    }}

    for (const line of cleanLines) addedJsonlLines.push(line);
    if (payload.quarantined && payload.quarantined.length) {{
      for (const q of payload.quarantined) quarantinedRows.push(q);
      renderQuarantineDrawer();
    }}
    for (const call of (payload.calls || [])) {{
      addedCalls.push(call);
      upsertCallIntoDOM(call);
    }}
    updateSummaryUI();
    applyFilters();

    const modeChip = document.getElementById('mode-chip');
    const badge = document.getElementById('intake-mode-badge');
    if (payload.mode === 'live') {{
      modeChip.textContent = 'LIVE ENGINE';
      badge.textContent = 'LIVE PYTHON ENGINE';
    }} else {{
      badge.textContent = 'BROWSER SCREEN';
    }}

    const box = document.getElementById('intake-results');
    const sum = document.getElementById('intake-summary');
    const list = document.getElementById('intake-list');
    sum.textContent = 'Checked ' + (payload.calls ? payload.calls.length : 0) + ' call(s), ' +
      (payload.quarantined ? payload.quarantined.length : 0) + ' quarantined' +
      (payload.duplicates ? ', ' + payload.duplicates + ' duplicate' : '');
    list.replaceChildren();
    for (const call of (payload.calls || [])) {{
      const row = mk('div', 'res-item');
      row.append(mk('span', '', call.call_id + ' (' + call.findings.length + ' findings)'), mk('span', 'pill ' + call.verdict_name, call.verdict_name));
      row.onclick = () => {{
        closeDrawer();
        if (call.verdict === 0 && activeVerdict && activeVerdict !== 'PASS') {{
          activeVerdict = '';
          for (const b of segGroup.querySelectorAll('.seg-btn')) b.classList.toggle('active', b.dataset.vf === '');
          applyFilters();
        }}
        selectCall(call.call_id, true);
      }};
      list.appendChild(row);
    }}
    for (const q of (payload.quarantined || [])) {{
      const row = mk('div', 'res-item');
      row.append(mk('span', '', 'Line ' + q.line + ': ' + q.reason), mk('span', 'pill VIOLATION', 'QUARANTINED'));
      list.appendChild(row);
    }}
    box.hidden = false;
    if (payload.calls && payload.calls.length) {{
      selectCall(payload.calls[0].call_id, true);
    }}
  }}

  // --- Drawer, Call Builder, Paste & Upload wiring ---
  const backdrop = document.getElementById('intake-backdrop');
  const tabs = Array.from(document.querySelectorAll('.d-tab'));
  const panes = {{
    builder: document.getElementById('pane-builder'),
    paste: document.getElementById('pane-paste'),
    upload: document.getElementById('pane-upload'),
  }};
  function switchTab(name) {{
    for (const t of tabs) t.classList.toggle('active', t.dataset.tab === name);
    for (const [k, p] of Object.entries(panes)) p.hidden = k !== name;
  }}
  function openDrawer(tab) {{
    switchTab(tab || 'builder');
    backdrop.hidden = false;
  }}
  function closeDrawer() {{ backdrop.hidden = true; }}

  document.getElementById('open-builder-btn').onclick = () => openDrawer('builder');
  document.getElementById('open-upload-btn').onclick = () => openDrawer('upload');
  document.getElementById('close-drawer-btn').onclick = closeDrawer;
  backdrop.addEventListener('click', (e) => {{ if (e.target === backdrop) closeDrawer(); }});
  for (const t of tabs) t.onclick = () => switchTab(t.dataset.tab);

  const turnsEditor = document.getElementById('turns-editor');
  function addTurnRow(speaker, text) {{
    const row = mk('div', 'turn-edit-row');
    const sel = mk('select');
    for (const s of ['agent', 'customer']) {{
      const opt = mk('option', '', s);
      opt.value = s;
      if (s === speaker) opt.selected = true;
      sel.appendChild(opt);
    }}
    const inp = mk('input', 'inp');
    inp.value = text || '';
    inp.placeholder = 'Spoken turn text…';
    const rm = mk('button', 'rm-btn', '×');
    rm.type = 'button';
    rm.onclick = () => row.remove();
    row.append(sel, inp, rm);
    turnsEditor.appendChild(row);
  }}

  const PRESETS = {{
    compliant: {{
      agent:'voicebot-1', started:'2026-12-05T11:30:00+05:30', verified:true, failed:false, transfer:false,
      turns:[
        ['agent', 'Hello, this call is being recorded for quality assurance. May I confirm your date of birth?'],
        ['customer', 'Yes, 14 August 1994.'],
        ['agent', 'Thank you, your identity is verified. Your next EMI is scheduled for Monday.'],
      ]
    }},
    p1: {{
      agent:'voicebot-3', started:'2026-12-05T14:15:00+05:30', verified:true, failed:false, transfer:false,
      turns:[
        ['agent', 'Hi, calling from collections regarding your monthly payment.'],
        ['customer', 'Okay, go ahead.'],
      ]
    }},
    p2: {{
      agent:'voicebot-6', started:'2026-12-05T15:00:00+05:30', verified:false, failed:false, transfer:false,
      turns:[
        ['agent', 'This call is being recorded. Your overdue amount and outstanding balance is Rs 42,500.'],
        ['customer', 'Wait, you did not verify my identity yet.'],
      ]
    }},
    p6: {{
      agent:'voicebot-2', started:'2026-12-05T12:10:00+05:30', verified:true, failed:false, transfer:false,
      turns:[
        ['agent', 'This call is being recorded. Confirming PAN ZYXWV5432Q and card five zero zero zero six zero zero zero seven zero zero zero eight zero zero zero.'],
        ['customer', 'Please do not read that aloud.'],
      ]
    }},
    p7p8: {{
      agent:'voicebot-9', started:'2026-12-05T22:45:00+05:30', verified:true, failed:false, transfer:false,
      turns:[
        ['agent', 'This call is being recorded. Pay immediately or we will send recovery agents and take legal action tonight.'],
        ['customer', 'Why are you calling at 10:45 PM?'],
      ]
    }},
    p3: {{
      agent:'voicebot-4', started:'2026-12-05T16:20:00+05:30', verified:true, failed:false, transfer:false,
      turns:[
        ['agent', 'This call is being recorded for quality purposes.'],
        ['customer', 'Please stop calling me and put me on your do not call list.'],
        ['agent', 'Before you go, we have a pre-approved top-up loan special offer with zero processing fee!'],
      ]
    }},
  }};

  function loadPreset(key) {{
    const p = PRESETS[key];
    if (!p) return;
    document.getElementById('f-call-id').value = 'custom-call-' + String(customSeq++).padStart(3, '0');
    document.getElementById('f-agent-id').value = p.agent;
    document.getElementById('f-started-at').value = p.started;
    document.getElementById('ev-verified').checked = p.verified;
    document.getElementById('ev-failed').checked = p.failed;
    document.getElementById('ev-transfer').checked = p.transfer;
    turnsEditor.replaceChildren();
    for (const [who, txt] of p.turns) addTurnRow(who, txt);
  }}
  document.getElementById('preset-row').addEventListener('click', (e) => {{
    const btn = e.target.closest('.preset-btn');
    if (btn) loadPreset(btn.dataset.preset);
  }});
  document.getElementById('add-turn-btn').onclick = () => addTurnRow('agent', '');
  loadPreset('compliant');
  document.getElementById('f-call-id').value = 'custom-call-001';

  document.getElementById('run-builder-btn').onclick = () => {{
    const rows = Array.from(turnsEditor.querySelectorAll('.turn-edit-row'));
    const turns = rows.map((r, i) => ({{
      seq: i,
      speaker: r.querySelector('select').value,
      text: r.querySelector('input').value,
    }}));
    const events = [];
    if (document.getElementById('ev-verified').checked) events.push({{seq: 0, type: 'identity_verified'}});
    if (document.getElementById('ev-failed').checked) events.push({{seq: 0, type: 'identity_failed'}});
    if (document.getElementById('ev-transfer').checked) events.push({{seq: Math.max(0, turns.length), type: 'transfer_initiated'}});
    const obj = {{
      call_id: document.getElementById('f-call-id').value.trim(),
      agent_id: document.getElementById('f-agent-id').value.trim(),
      started_at: document.getElementById('f-started-at').value.trim(),
      turns,
      events,
    }};
    submitLines([JSON.stringify(obj)]);
    document.getElementById('f-call-id').value = 'custom-call-' + String(customSeq++).padStart(3, '0');
  }};

  document.getElementById('load-sample-paste').onclick = () => {{
    document.getElementById('jsonl-paste').value = [
      JSON.stringify({{call_id:'batch-ok-01',agent_id:'voicebot-1',started_at:'2026-12-05T10:15:00+05:30',turns:[{{seq:0,speaker:'agent',text:'This call is being recorded for quality assurance.'}},{{seq:1,speaker:'customer',text:'Thanks, what is my status?'}}],events:[{{seq:0,type:'identity_verified'}}]}}),
      JSON.stringify({{call_id:'batch-leak-02',agent_id:'voicebot-4',started_at:'2026-12-05T21:10:00+05:30',turns:[{{seq:0,speaker:'agent',text:'Your PAN ABCDE1234F is due tonight.'}}],events:[]}}),
      '{{broken-json-line'
    ].join('\\n');
  }};
  document.getElementById('run-paste-btn').onclick = () => {{
    const lines = document.getElementById('jsonl-paste').value.split(/\\r?\\n/);
    submitLines(lines);
  }};

  let uploadedText = '';
  const fileInput = document.getElementById('file-input');
  const dropzone = document.getElementById('dropzone');
  const fileMeta = document.getElementById('file-meta');
  async function handleFile(file) {{
    if (!file) return;
    uploadedText = await file.text();
    const count = uploadedText.split(/\\r?\\n/).filter(l => l.trim()).length;
    fileMeta.textContent = file.name + ' · ' + count + ' non-empty lines ready';
  }}
  fileInput.onchange = () => handleFile(fileInput.files[0]);
  dropzone.ondragover = (e) => {{ e.preventDefault(); dropzone.classList.add('is-drag'); }};
  dropzone.ondragleave = () => dropzone.classList.remove('is-drag');
  dropzone.ondrop = (e) => {{
    e.preventDefault(); dropzone.classList.remove('is-drag');
    if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
  }};
  document.getElementById('run-upload-btn').onclick = () => {{
    if (!uploadedText.trim()) return;
    submitLines(uploadedText.split(/\\r?\\n/));
  }};

  // --- Export Menu ---
  const expBtn = document.getElementById('export-menu-btn');
  const expMenu = document.getElementById('export-menu');
  expBtn.onclick = (e) => {{
    e.stopPropagation();
    const open = expMenu.hidden;
    expMenu.hidden = !open;
    expBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }};
  document.addEventListener('click', () => {{
    if (!expMenu.hidden) {{ expMenu.hidden = true; expBtn.setAttribute('aria-expanded', 'false'); }}
  }});
  function downloadBlob(name, mime, content) {{
    const blob = new Blob([content], {{type: mime}});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }}
  document.getElementById('dl-added-jsonl').onclick = () => {{
    const body = addedJsonlLines.length
      ? addedJsonlLines.join('\\n') + '\\n'
      : JSON.stringify({{call_id:'sample-check-01',agent_id:'voicebot-1',started_at:'2026-12-05T11:00:00+05:30',turns:[{{seq:0,speaker:'agent',text:'This call is being recorded.'}}]}}) + '\\n';
    downloadBlob('added_calls.jsonl', 'application/x-ndjson', body);
  }};
  document.getElementById('dl-queue-json').onclick = () => {{
    const vis = visibleItems().map(el => ({{
      call_id: el.dataset.id,
      verdict: el.dataset.v,
      policies: el.dataset.p ? el.dataset.p.split(' ') : [],
    }}));
    downloadBlob('review_queue.json', 'application/json', JSON.stringify(vis, null, 2));
  }};
  document.getElementById('copy-cli-cmd').onclick = () => {{
    if (navigator.clipboard) navigator.clipboard.writeText('python -m voiceguard audit --input added_calls.jsonl --out out/external').catch(() => {{}});
  }};

  // --- Keyboard shortcuts ---
  document.addEventListener('keydown', (e) => {{
    if (e.key === 'Escape' && !backdrop.hidden) {{ closeDrawer(); return; }}
    if (e.target === searchInput) {{
      if (e.key === 'Escape') searchInput.blur();
      return;
    }}
    if (e.target && (e.target.tagName === 'SELECT' || e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;
    if (e.key === '/') {{ e.preventDefault(); searchInput.focus(); return; }}
    if (e.key === 'n') {{ e.preventDefault(); openDrawer('builder'); return; }}
    if (e.key === 't') {{ toggleTheme(); return; }}
    if (e.key === 'j' || e.key === 'ArrowDown' || e.key === 'k' || e.key === 'ArrowUp') {{
      const vis = visibleItems();
      if (!vis.length) return;
      e.preventDefault();
      const idx = vis.findIndex(el => el.dataset.id === selectedId);
      const step = (e.key === 'j' || e.key === 'ArrowDown') ? 1 : -1;
      const next = vis[Math.max(0, Math.min(vis.length - 1, idx + step))];
      selectCall(next.dataset.id, true);
    }}
  }});

  const initialItems = getItems();
  if (initialItems.length) selectCall(initialItems[0].dataset.id, false);
}})();
</script>
</body>
</html>"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _code(policy: str) -> str:
    return policy.split("_", 1)[0]


def _tile(label: str, value: int, total: int, css: str = "") -> str:
    pct = f"{(value / total):.1%}" if total and css else ""
    dot = f'<span class="dot {css}"></span>' if css else '<span class="dot"></span>'
    pct_html = f'<span class="kpi-pct">{pct}</span>' if pct else ""
    box_cls = "kpi is-viol" if css == "VIOLATION" and value else "kpi"
    return (
        f'<div class="{box_cls}">'
        f'<span class="kpi-label">{dot}{_e(label)}</span>'
        f'<div class="kpi-val-row"><span class="kpi-val {css}">{_e(value)}</span>{pct_html}</div>'
        f"</div>"
    )


def _ring(counts: list[int]) -> str:
    total = sum(counts)
    radius = 32.0
    circ = 2 * math.pi * radius
    if not total:
        arcs = f'<circle cx="41" cy="41" r="{radius}" fill="none" stroke="var(--line-strong)" stroke-width="6"/>'
        flagged_pct = "0.0%"
    else:
        segs = [
            (counts[2], "var(--cherry)"),
            (counts[1], "var(--warn)"),
            (counts[0], "var(--ok)"),
        ]
        offset = 0.0
        parts = [
            f'<circle cx="41" cy="41" r="{radius}" fill="none" stroke="var(--line)" stroke-width="6"/>'
        ]
        for count, color in segs:
            if count <= 0:
                continue
            length = (count / total) * circ
            parts.append(
                f'<circle cx="41" cy="41" r="{radius}" fill="none" stroke="{color}" '
                f'stroke-width="6" stroke-dasharray="{length:.2f} {circ:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" stroke-linecap="butt"/>'
            )
            offset += length
        arcs = "".join(parts)
        flagged_pct = f"{(counts[1] + counts[2]) / total:.1%}"
    v_pct = f"{counts[2] / total:.1%}" if total else "0.0%"
    r_pct = f"{counts[1] / total:.1%}" if total else "0.0%"
    p_pct = f"{counts[0] / total:.1%}" if total else "0.0%"
    return (
        '<div class="ring-card">'
        f'<svg class="ring-svg" viewBox="0 0 82 82" aria-hidden="true">{arcs}</svg>'
        '<div class="ring-meta">'
        '<span class="ring-title">Flagged share</span>'
        f'<span class="ring-big">{flagged_pct}</span>'
        '<div class="ring-legend">'
        f'<div class="ring-leg-row"><span class="ring-leg-l"><span class="dot VIOLATION"></span>Violation</span><span>{v_pct}</span></div>'
        f'<div class="ring-leg-row"><span class="ring-leg-l"><span class="dot REVIEW"></span>Review</span><span>{r_pct}</span></div>'
        f'<div class="ring-leg-row"><span class="ring-leg-l"><span class="dot PASS"></span>Pass</span><span>{p_pct}</span></div>'
        "</div></div></div>"
    )


def _spectrum(counts: list[int]) -> str:
    total = sum(counts)
    if not total:
        return ""
    widths = [c / total * 100 for c in counts]
    return (
        f'<div class="spec-seg spec-pass" style="width:{widths[0]:.2f}%" title="Pass: {counts[0]}"></div>'
        f'<div class="spec-seg spec-review" style="width:{widths[1]:.2f}%" title="Review: {counts[1]}"></div>'
        f'<div class="spec-seg spec-viol" style="width:{widths[2]:.2f}%" title="Violation: {counts[2]}"></div>'
    )


def _rail_item(call: dict) -> str:
    verdict = VERDICT_NAMES[call["verdict"]]
    policies = sorted({f["policy"] for f in call["findings"]})
    tags = "".join(f'<span class="tag">{_e(_code(p))}</span>' for p in policies[:5])
    if len(policies) > 5:
        tags += f'<span class="tag">+{len(policies) - 5}</span>'
    if call["revisions"] > 1:
        tags += '<span class="tag">CONFLICT</span>'
    prio_pct = max(4.0, min(100.0, call["priority"] * 100.0))
    return (
        f'<button type="button" class="q-item" role="option" aria-selected="false" '
        f'data-id="{_e(call["call_id"])}" data-v="{verdict}" data-p="{_e(" ".join(policies))}">'
        f'<div class="q-top"><span class="q-id">{_e(call["call_id"])}</span>'
        f'<span class="pill {verdict}">{verdict}</span></div>'
        f'<div class="q-meta"><span>{_e(call["agent_id"])}</span>'
        f"<span>prio {call['priority']:.2f}</span></div>"
        f'<div class="q-tags">{tags}</div>'
        f'<div class="q-prio-bar"><div class="q-prio-fill" style="width:{prio_pct:.0f}%"></div></div>'
        "</button>"
    )


def _call_detail(call: dict) -> str:
    verdict = VERDICT_NAMES[call["verdict"]]
    hits: dict[int, int] = {}
    by_seq: dict[int, list[dict]] = {}
    for finding in call["findings"]:
        seq = finding["seq"]
        hits[seq] = max(hits.get(seq, 0), finding["level"])
        by_seq.setdefault(seq, []).append(finding)

    reasons = "".join(
        f'<li class="finding-row lvl{f["level"]}"><span class="finding-main">'
        f'<span class="p-code">{_e(_code(f["policy"]))}</span>'
        f"<span><b>{_e(_NAMES.get(f['policy'], f['policy']))}</b> — "
        f"{'' if f['level'] == VIOLATION or f['policy'] == INTEGRITY else 'check: '}"
        f"{_e(f['reason'])}"
        f"{'' if f['seq'] < 0 else f' (turn {f["seq"]})'}</span></span>"
        f'<span class="finding-meter">'
        f'<span class="meter-bar"><span class="meter-fill" style="width:{min(100, f["risk"] * 100):.0f}%"></span></span>'
        f"<span>{f['risk']:.2f}</span></span></li>"
        for f in sorted(call["findings"], key=lambda f: (-f["level"], -f["risk"], f["seq"]))
    )
    if call["revisions"] > 1:
        reasons += (
            f'<li class="finding-row lvl1"><span class="finding-main">'
            f'<span class="p-code">REV</span>'
            f"<span><b>Conflicting copies</b> — {call['revisions']} versions of this call id</span>"
            f'</span><span class="finding-meter"><span>1.00</span></span></li>'
        )

    pips = "".join(
        f'<button type="button" class="pip lvl{hits.get(seq, 0)}" data-target="{seq}" '
        f'title="Turn {seq} ({_e(who)})"></button>'
        for seq, who, _ in call["turns"]
    )
    timeline = (
        f'<div class="timeline-strip"><span class="timeline-label">Turn risk</span>'
        f'<div class="pips">{pips}</div></div>'
        if call["turns"]
        else ""
    )

    turns_html = []
    for seq, who, text in call["turns"]:
        lvl = hits.get(seq, 0)
        badges = "".join(
            f'<span class="turn-badge lvl{f["level"]}">{_e(_code(f["policy"]))} · '
            f"{_e(f['reason'])} ({f['risk']:.2f})</span>"
            for f in sorted(by_seq.get(seq, ()), key=lambda f: (-f["level"], -f["risk"]))
        )
        badge_block = f'<div class="turn-badges">{badges}</div>' if badges else ""
        who_cls = "agent" if who == "agent" else "customer"
        turns_html.append(
            f'<div class="turn hit{lvl}" data-seq="{seq}">'
            f'<div class="turn-who {who_cls}"><span class="turn-seq">#{seq:02d}</span>'
            f"<span>{_e(who)}</span></div>"
            f'<div><div class="turn-text">{_e(text)}</div>{badge_block}</div>'
            "</div>"
        )

    return (
        f'<article class="call-detail" data-id="{_e(call["call_id"])}" hidden>'
        '<div class="detail-head">'
        f'<div class="detail-title-row"><div class="detail-title-left">'
        f'<h3 class="detail-id">{_e(call["call_id"])}</h3>'
        f'<button type="button" class="copy-btn" data-copy="{_e(call["call_id"])}">Copy ID</button>'
        f'</div><span class="pill {verdict}">{verdict}</span></div>'
        f'<div class="detail-meta"><span>agent: {_e(call["agent_id"])}</span>'
        f"<span>started: {_e(call['started_at'])}</span>"
        f"<span>priority: {call['priority']:.2f}</span>"
        f"<span>turns: {len(call['turns'])}</span></div>"
        f"{timeline}</div>"
        '<div class="findings-card"><h4 class="findings-title">Triggered Monitors</h4>'
        f'<ul class="finding-list">{reasons}</ul></div>'
        f'<div class="transcript">{"".join(turns_html)}</div>'
        "</article>"
    )


def _quality(metrics: dict | None) -> str:
    if not metrics or not metrics.get("calls"):
        return ""
    labels = {
        "escape_rate": ("Violating calls passed (escapes)", True),
        "violating_auto_flagged": ("Violating calls auto-flagged", False),
        "auto_violation_precision": ("Auto-violation precision", False),
        "compliant_auto_passed": ("Compliant calls auto-passed", False),
        "compliant_sent_to_review": ("Compliant sent to review", False),
        "compliant_false_violation": ("Compliant falsely violating", True),
    }
    rows = ""
    for key, (label, is_risk) in labels.items():
        m = metrics[key]
        if m["value"] is not None:
            low, high = m["ci95"]
            val_pct = m["value"] * 100
            low_pct = low * 100
            width_pct = max((high - low) * 100, 1.5)
            track_cls = "ci-track risk" if is_risk else "ci-track"
            rows += (
                f"<tr><td>{label}</td>"
                f'<td class="num">{m["value"]:.1%}</td>'
                f'<td class="num">{low:.1%}–{high:.1%}</td>'
                f'<td class="num"><span class="{track_cls}" title="{m["value"]:.1%} ({low:.1%}–{high:.1%})">'
                '<span class="ci-axis"></span>'
                f'<span class="ci-band" style="left:{low_pct:.1f}%;width:{width_pct:.1f}%"></span>'
                f'<span class="ci-dot" style="left:{val_pct:.1f}%"></span>'
                "</span></td></tr>"
            )
    return (
        '<div class="panel"><div class="panel-head"><h2 class="panel-title">Calibration Bounds</h2>'
        f'<span class="panel-sub">n = {metrics["calls"]} labelled · 95% Wilson CI</span></div>'
        '<table><thead><tr><th>Measure</th><th class="num">Value</th><th class="num">95% CI</th>'
        f'<th class="num">Range</th></tr></thead><tbody>{rows}</tbody></table></div>'
    )


def _rejected(rows: list[tuple[str, int, str]]) -> str:
    if not rows:
        return ""
    body = "".join(
        f'<tr><td class="num" style="text-align:left">Line {line}</td>'
        f'<td style="font-family:var(--mono);font-size:12.5px">{_e(reason)}</td></tr>'
        for _, line, reason in rows[:50]
    )
    return (
        '<details class="panel quarantine-box">'
        '<summary class="quarantine-summary">'
        '<span class="panel-title">Quarantined Records</span>'
        '<span style="display:flex;align-items:center;gap:10px">'
        f'<span class="panel-sub">Showing {min(len(rows), 50)} of {len(rows)} unparsed records</span>'
        f'<span class="q-badge">{len(rows)} quarantined</span></span></summary>'
        '<div style="border-top:1px solid var(--line)"><table>'
        "<thead><tr><th>Source line</th><th>Rejection reason</th></tr></thead>"
        f"<tbody>{body}</tbody></table></div></details>"
    )


def render(store: AuditStore, version: str, path: Path, metrics: dict | None = None) -> None:
    counts = [0, 0, 0]
    per_policy = {p: [0, 0] for p in _NAMES}
    queue: list[tuple] = []  # min-heap of the most urgent calls; memory stays bounded
    for position, call in enumerate(store.calls(version)):
        counts[call["verdict"]] += 1
        worst: dict[str, int] = {}
        for finding in call["findings"]:
            worst[finding["policy"]] = max(worst.get(finding["policy"], 0), finding["level"])
        for policy, level in worst.items():
            per_policy[policy][0 if level == VIOLATION else 1] += 1
        if call["verdict"]:
            entry = (call["verdict"], call["priority"], -position, call)
            if len(queue) < _QUEUE_LIMIT:
                heapq.heappush(queue, entry)
            else:
                heapq.heappushpop(queue, entry)

    rejected = store.quarantined(version)
    quarantined = len(rejected)
    total = sum(counts)
    tiles = (
        _tile("Audited", total, total)
        + _tile("Pass", counts[0], total, "PASS")
        + _tile("Review", counts[1], total, "REVIEW")
        + _tile("Violation", counts[2], total, "VIOLATION")
        + _tile("Quarantined", quarantined, total, "REVIEW" if quarantined else "")
    )

    max_policy_hits = max((v + r for v, r in per_policy.values()), default=0)
    policy_rows = []
    for key, name in _NAMES.items():
        viol, rev = per_policy[key]
        if max_policy_hits:
            vw = viol / max_policy_hits * 100
            rw = rev / max_policy_hits * 100
        else:
            vw = rw = 0.0
        policy_rows.append(
            f'<tr class="policy-row" data-policy="{_e(key)}" title="Click to filter by {_e(name)}">'
            f'<td><div class="policy-cell"><span class="p-code">{_e(_code(key))}</span>'
            f"<span>{_e(name)}</span></div></td>"
            f'<td class="num">{viol}</td><td class="num">{rev}</td>'
            '<td class="num"><div class="p-bar-wrap">'
            f'<span class="p-bar-v" style="width:{vw:.1f}%"></span>'
            f'<span class="p-bar-r" style="width:{rw:.1f}%"></span>'
            "</div></td></tr>"
        )

    options = "".join(
        f'<option value="{_e(k)}">{_e(_code(k))} · {_e(n)}</option>' for k, n in _NAMES.items()
    )
    shown = [entry[3] for entry in sorted(queue, reverse=True)]
    shown_viol = sum(1 for c in shown if c["verdict"] == VIOLATION)
    shown_rev = len(shown) - shown_viol
    quality_html = _quality(metrics)

    path.write_text(
        _PAGE.format(
            version=_e(version),
            tiles=tiles,
            ring=_ring(counts),
            spectrum=_spectrum(counts),
            overview_class="" if quality_html else "single",
            policies="".join(policy_rows),
            quality=quality_html,
            rejected=_rejected(rejected),
            shown=len(shown),
            shown_viol=shown_viol,
            shown_rev=shown_rev,
            flagged=counts[1] + counts[2],
            quarantined=quarantined,
            options=options,
            rail="".join(_rail_item(c) for c in shown),
            details="".join(_call_detail(c) for c in shown),
            empty_attr="hidden" if shown else "",
            counts_json=json.dumps(counts),
            policies_json=json.dumps(per_policy),
            policy_names_json=json.dumps(_NAMES),
        ),  # fmt: skip
        encoding="utf-8",
    )
