"use strict";
const element = id => document.getElementById(id);
const surface = element("surface"), viewport = element("viewport"), widgets = element("widgets");
const token = location.hash.slice(1) || sessionStorage.getItem("open-gdu-preview");
if (token) {
  sessionStorage.setItem("open-gdu-preview", token);
  history.replaceState(null, "", location.pathname);
}
let instance = 0, sequence = 0, assets = "", size = [0, 0], actualSize = false;
let requestState = "", objectURL = "", queue = [], sending = false, scheduled = false;
const held = new Set();
const headers = { Authorization: "Bearer " + token };
const roles = { Button:"button", DefaultButton:"button", CheckBox:"checkbox", ToggleButton:"button",
  RadioButton:"radio", TextInput:"textbox", MultilineTextInput:"textbox", ComboBox:"combobox",
  Slider:"slider", SpinButton:"spinbutton", Tab:"tab", Link:"link", Label:"note" };

function layout() {
  if (!size[0]) return;
  const scale = actualSize ? 1 : Math.min(viewport.clientWidth / size[0], viewport.clientHeight / size[1]);
  surface.style.width = Math.max(1, size[0] * scale) + "px";
  surface.style.height = Math.max(1, size[1] * scale) + "px";
}
let resizeTimer = 0, lastSize = "";
function matchWindow() {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(async () => {
    if (!instance || document.hidden) return;
    const width = actualSize ? 1260 : Math.max(390, Math.min(2400, viewport.clientWidth));
    const height = actualSize ? 820 : Math.max(460, Math.min(1500, viewport.clientHeight));
    const key = [instance,width,height].join("/");
    if (key === lastSize) return;
    try {
      if ((await post("/size", {width,height})).ok) lastSize = key;
    } catch { /* A reconnect will retry. */ }
  }, 120);
}
new ResizeObserver(() => { layout(); matchWindow(); }).observe(viewport);
element("zoom").onclick = () => {
  actualSize = !actualSize;
  element("zoom").setAttribute("aria-pressed", String(actualSize));
  element("zoom").textContent = actualSize ? "Fit to panel" : "Desktop size";
  layout(); matchWindow();
};

function state(value) {
  requestState = value;
  const message = {building:"Building native app…", error:"Build failed · see build.log",
    pending:"Native update ready", restarting:"Relaunching…", closed:"Native window closed",
    live:"", offline:"Reconnecting…", locked:"Open this session’s preview link."}[value] || "";
  element("status").textContent = message;
  element("relaunch").hidden = value !== "pending" && value !== "closed";
  element("relaunch").textContent = value === "closed" ? "Open native window" : "Apply build…";
  if (value === "closed" || value === "locked") { surface.hidden = true; sequence = 0; }
  element("notice").hidden = !surface.hidden;
  element("notice").textContent = message || "Waiting for the native window…";
}
async function post(path, body) {
  return fetch(path, {method:"POST", headers:{...headers,"Content-Type":"application/json"},
    body:JSON.stringify({...body, instance}), cache:"no-store"});
}
element("relaunch").onclick = () => requestState === "closed" ? post("/relaunch", {}) : element("confirm").showModal();
element("confirm").onclose = () => {
  if (element("confirm").returnValue === "relaunch") post("/relaunch", {});
};

function syncWidgets(nodes) {
  // Keep each DOM target alive across frames so a Codex annotation stays on its native widget.
  const old = new Map(Array.from(widgets.children, n => [n.id,n]));
  for (const [order, item] of nodes.entries()) {
    const id = "gdu-" + item.id;
    let node = old.get(id);
    if (!node) {
      node = document.createElement("span");
      node.className = "native"; node.id = id;
      widgets.append(node);
    }
    old.delete(id);
    node.dataset.nativeRole = item.role;
    node.setAttribute("role", roles[item.role] || "group");
    node.setAttribute("aria-label", item.name);
    node.setAttribute("aria-disabled", String(item.disabled));
    if (node.textContent !== item.name) node.textContent = item.name;
    const [x,y,w,h] = item.rect;
    node.style.cssText = "left:"+(100*x/size[0])+"%;top:"+(100*y/size[1])+"%;width:"+
      (100*w/size[0])+"%;height:"+(100*h/size[1])+"%;z-index:"+(order+1);
  }
  for (const node of old.values()) node.remove();
}
async function display(bytes) {
  const len = new DataView(bytes).getUint32(0);
  const meta = JSON.parse(new TextDecoder().decode(new Uint8Array(bytes,4,len)));
  const url = URL.createObjectURL(new Blob([new Uint8Array(bytes,4+len)], {type:"image/png"}));
  const next = new Image();
  try { next.src = url; await next.decode(); } catch (error) { URL.revokeObjectURL(url); throw error; }
  const [width,height] = meta.size;
  if (!(width > 0 && height > 0) || Math.abs(next.naturalWidth/width - next.naturalHeight/height) > 0.02) {
    URL.revokeObjectURL(url);
    throw new Error("Native viewport changed during capture");
  }
  const previous = objectURL;
  objectURL = url; element("pixels").src = url;
  size = meta.size; surface.hidden = false; element("notice").hidden = true;
  layout(); syncWidgets(meta.widgets);
  if (previous) URL.revokeObjectURL(previous);
}
async function frames() {
  if (!token) { state("locked"); return; }
  for (;;) {
    if (document.hidden) {
      await new Promise(resolve => document.addEventListener("visibilitychange",resolve,{once:true}));
      continue;
    }
    try {
      const response = await fetch("/frame?after="+sequence, {headers,cache:"no-store"});
      if (response.status === 403) { state("locked"); return; }
      if (!response.ok) throw new Error("Frame unavailable");
      const version = response.headers.get("X-Assets");
      if (assets && version !== assets) { location.reload(); return; }
      assets = version;
      const nextInstance = Number(response.headers.get("X-Instance"));
      if (instance !== nextInstance) {
        instance = nextInstance; matchWindow(); queue = []; held.clear(); surface.hidden = true; sequence = 0;
      }
      state(response.headers.get("X-Preview-State"));
      if (response.status === 200) {
        await display(await response.arrayBuffer());
        sequence = Number(response.headers.get("X-Frame"));
      }
    } catch {
      state("offline");
      await new Promise(resolve => setTimeout(resolve,1000));
    }
  }
}
function enqueue(event) {
  if (!instance || surface.hidden) return;
  if (event.kind === "move" && queue.at(-1)?.kind === "move") queue[queue.length-1] = event;
  else queue.push(event);
  if (!scheduled && !sending) { scheduled=true; requestAnimationFrame(flush); }
}
async function flush() {
  scheduled=false;
  if (sending) return;
  sending=true;
  try {
    while (queue.length) {
      const events=queue.splice(0,64);
      const result=await post("/input",{size,events});
      if (!result.ok) { queue=[]; break; }
    }
  } catch { queue=[]; state("offline"); } finally { sending=false; }
}
const mods = e => Number(e.shiftKey) + 2*Number(e.ctrlKey) + 4*Number(e.altKey) + 8*Number(e.metaKey);
function point(e) {
  const box=surface.getBoundingClientRect();
  return {x:(e.clientX-box.left)*size[0]/box.width,y:(e.clientY-box.top)*size[1]/box.height};
}
surface.onpointermove = e => enqueue({kind:"move",...point(e),mods:mods(e)});
surface.onpointerdown = e => {
  if (e.button > 2) return;
  e.preventDefault(); surface.focus({preventScroll:true}); surface.setPointerCapture(e.pointerId);
  held.add(e.button);
  enqueue({kind:"button",...point(e),button:e.button,down:true,mods:mods(e)});
};
surface.onpointerup = e => {
  if (!held.delete(e.button)) return;
  enqueue({kind:"button",...point(e),button:e.button,down:false,mods:mods(e)});
};
function release() {
  for (const button of held) enqueue({kind:"button",x:-1,y:-1,button,down:false,mods:0});
  held.clear(); enqueue({kind:"leave"});
}
surface.onpointercancel = release;
surface.onpointerleave = () => { if (!held.size) enqueue({kind:"leave"}); };
surface.onblur = release;
surface.oncontextmenu = e => e.preventDefault();
surface.onwheel = e => {
  e.preventDefault();
  const scale = (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? viewport.clientHeight : 1) * size[0]/surface.clientWidth;
  enqueue({kind:"wheel", ...point(e), dx:e.deltaX*scale, dy:e.deltaY*scale, mods:mods(e)});
};
surface.onclick = e => {
  // Browser accessibility activation has no pointer-down or pointer-up sequence.
  const node=e.target.closest(".native");
  if (e.detail || !node || node.getAttribute("aria-disabled")==="true") return;
  const box=node.getBoundingClientRect(), p=point({clientX:box.left+box.width/2,clientY:box.top+box.height/2});
  for (const down of [true,false]) enqueue({kind:"button",...p,button:0,down,mods:0});
};
surface.onkeydown = surface.onkeyup = e => {
  if (e.isComposing || e.key === "Process") return;
  const down=e.type==="keydown";
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase()==="v") return;
  if ((e.metaKey || e.ctrlKey) && ["r","l","w","t"].includes(e.key.toLowerCase())) return;
  e.preventDefault();
  enqueue({kind:"key", key:e.key, down, repeat:e.repeat, mods:mods(e)});
  if (down && !e.metaKey && !e.ctrlKey && [...e.key].length === 1) enqueue({kind:"text",text:e.key});
};
surface.oncompositionend = e => { if (e.data) enqueue({kind:"text", text:e.data}); };
surface.onpaste = e => {
  const text=e.clipboardData?.getData("text/plain");
  if (text) { e.preventDefault(); enqueue({kind:"paste",text}); }
};
frames();
