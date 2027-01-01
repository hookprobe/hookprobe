# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A moving picture of a real page: somebody points, clicks and types, and the page answers. film.py screen starts it.

The browser opens the real page and does the steps of the project. Each answer of the page is photographed once. Then a
second page lays the photographs on top of each other and moves the pointer, with the durations and curves of tokens.json,
and is photographed picture by picture. So nothing on the screen is drawn by us, and the same project gives the same pictures.
"""
import json
import os

import film_page

MOVE, LAG = 0.7, 0.12                                    # seconds the pointer needs, and until the page has answered

STAGE = """<!doctype html><html lang="en" data-theme="dark"><meta charset="utf-8">
<link rel="stylesheet" href="dist/tokens.css"><link rel="stylesheet" href="dist/type.css"><link rel="stylesheet" href="dist/pieces.css">
<style>html,body{margin:0;background:var(--hp-color-surface-brand)}.view{position:relative;width:%(w)spx;height:%(h)spx;overflow:hidden}.cam{position:absolute;inset:0;transform-origin:0 0}
.cam img{position:absolute;inset:0;width:100%%;height:100%%}svg{position:absolute;left:0;top:0;overflow:visible}.press{fill:none;stroke:var(--hp-color-text-on-brand);stroke-width:2;opacity:0}
.arrow{fill:var(--hp-color-text-on-brand);stroke:var(--hp-color-surface-brand);stroke-width:1.5}
p{margin:0;height:%(foot)spx;display:flex;align-items:center;padding:0 var(--hp-space-24);font:var(--hp-type-product-label);font-size:%(label)spx;color:var(--hp-color-text-on-brand-secondary)}</style>
<div class="view"><div class="cam">%(images)s<svg width="1" height="1"><g class="hand"><circle class="press" r="14"/><path class="arrow" d="M0 0v18l4.6-4.4 3 7 3.2-1.4-3-6.8H14z"/></g></svg></div></div>%(mark)s
<script>const S=%(states)s,M=%(motion)s,W=%(w)s,H=%(h)s,END=%(end)s,all=[];const q=s=>document.querySelector(s);
const run=(e,k,o)=>all.push(e.animate(k,{fill:'both',...o}));
document.querySelectorAll('.cam img').forEach((e,i)=>{if(i)run(e,[{opacity:0},{opacity:1}],{delay:S[i].at*1000,duration:M.answer,easing:M.easeIn})});
const path=(e,keys)=>run(e,keys.map(k=>({offset:Math.min(1,k.t/END),transform:k.v,easing:k.e||'linear'})),{duration:END*1000});
const spots=[],looks=[];let at=[W*.62,H*.92],cam='translate(0px,0px) scale(1)';
const put=p=>`translate(${p[0]}px,${p[1]}px)`;spots.push({t:0,v:put(at)});looks.push({t:0,v:cam});
for(const s of S){if(s.hand){const a=Math.max(spots.at(-1).t,s.hand.at-%(move)s);spots.push({t:a,v:put(at),e:M.standard});at=s.hand.to;spots.push({t:s.hand.at,v:put(at)});
  if(s.hand.press)run(q('.press'),[{opacity:.9,transform:'scale(.3)'},{opacity:0,transform:'scale(1)'}],{delay:s.hand.at*1000,duration:M.press,easing:M.easeIn,fill:'none'})}
 if(s.look){looks.push({t:s.look.at,v:cam,e:M.standard});const k=Math.min(W/s.look.box[2],H/s.look.box[3],2.5),x=Math.min(0,Math.max(W-W*k,W/2-k*(s.look.box[0]+s.look.box[2]/2))),y=Math.min(0,Math.max(H-H*k,H/2-k*(s.look.box[1]+s.look.box[3]/2)));
  cam=`translate(${x}px,${y}px) scale(${k})`;looks.push({t:s.look.at+M.look/1000,v:cam})}}
spots.push({t:END,v:put(at)});looks.push({t:END,v:cam});path(q('.hand'),spots);path(q('.cam'),looks);all.forEach(a=>a.pause());
const at_=s=>{for(const a of all)a.currentTime=s*1000;return getComputedStyle(q('.hand')).transform+getComputedStyle(q('.cam')).transform+[...document.querySelectorAll('.cam img,.press')].map(e=>(+getComputedStyle(e).opacity).toFixed(3)).join()};
Promise.all([document.fonts.ready,...[...document.images].map(i=>i.decode())]).then(()=>document.documentElement.dataset.ready=1)</script></html>"""


def act(browser, page, film, folder, site):
    """Do the steps on the real page. Returns one state for each answer: from when it is seen, its photograph, the hand, the look."""
    out = []

    def shoot(at, **more):
        name = f"state-{len(out):03d}.png"
        browser.picture(os.path.join(folder, name))
        out.append({"at": round(at, 3), "file": name, **more})

    def wait(step):
        if "do" in step:                                 # what a visitor did before: answered a question, scrolled down
            browser.js(step["do"])
        if "until" in step:
            film_page.wait(browser, step["until"])
        browser.js(f"new Promise(r => setTimeout(r, {step.get('settle', 350)}))")
    for step in film["steps"]:
        at, more = step["at"], {}
        site.answers.update(step.get("then", {}))        # something happens in the meantime, and the device reports it from now on
        if "look" in step:
            x, y, w, h = film_page.find(browser, step["look"]) if isinstance(step["look"], dict) else step["look"]
            pad = step.get("air", 24)
            more["look"] = {"at": at, "box": [x - pad, y - pad, w + 2 * pad, h + 2 * pad]}
        if "open" in step:
            browser.open(site.url + step["open"])
            wait(step)
            shoot(at, **more)
        elif "click" in step:
            if film_page.reach(browser, step["click"]):
                browser.js("new Promise(r => setTimeout(r, 200))")
                shoot(at - MOVE - 0.3)
            x, y, w, h = film_page.find(browser, step["click"])
            place = [x + w / 2, y + h / 2]
            for kind in ("mousePressed", "mouseReleased"):
                browser("Input.dispatchMouseEvent", type=kind, x=place[0], y=place[1], button="left", clickCount=1)
            wait(step)
            browser("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)
            shoot(at + LAG, hand={"at": at, "to": place, "press": True}, **more)
        elif "show" in step:                             # scroll there, where the page is too small to show it
            if film_page.reach(browser, step["show"]):
                browser.js("new Promise(r => setTimeout(r, 200))")
                shoot(at)
        elif "type" in step:
            for i, letter in enumerate([step["type"]] if step.get("whole") else step["type"]):
                browser("Input.insertText", text=letter)
                browser.js("new Promise(r => setTimeout(r, 60))")
                if step.get("whole") or i == len(step["type"]) - 1:
                    wait(step)
                shoot(at + i * step.get("pace", 0.09), **(more if i == 0 else {}))
        else:                                            # only a look
            shoot(at, **more)
    return out


def stage(film, states, value, mark):
    """The page that plays the photographs."""
    w, h = film["page"]["size"]
    foot = film.get("foot", 40) if mark else 0
    return STAGE % {"w": w, "h": h, "foot": foot, "label": film.get("mark", 14), "move": MOVE, "end": film["seconds"], "images": "".join(f'<img src="{s["file"]}" alt="">' for s in states), "mark": f"<p>{mark}</p>" if mark else "",
                    "states": json.dumps(states), "motion": json.dumps(value)}, [w, h + foot]
