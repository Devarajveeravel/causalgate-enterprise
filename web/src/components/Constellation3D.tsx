// The gate, in 3D: agents on an inner ring (each wearing a ring that shows its remaining autonomy budget), tools on an
// outer ring, the CausalGate gate at the centre. Recorded governed decisions replay as pulses of light that travel
// agent -> gate -> tool: an allow passes through, an approval holds at the gate before continuing, a block bursts at
// the gate. Plain three.js (no scene-graph framework) and loaded only on pages that show it.
import { useEffect, useRef } from "react";
import * as THREE from "three";
import { ACTION_COLOR, MODE_COLOR, agentName, type Action, type Mode } from "../lib/assurance";

export interface GraphAgent { id: string; mode: Mode; percent: number }
export interface GraphEvent { id: string; agent: string; tool: string; action: Action }

function glowTexture(): THREE.CanvasTexture {
  const c = document.createElement("canvas");
  c.width = c.height = 64;
  const g = c.getContext("2d")!;
  const grd = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  grd.addColorStop(0, "rgba(255,255,255,1)");
  grd.addColorStop(0.25, "rgba(255,255,255,0.45)");
  grd.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grd;
  g.fillRect(0, 0, 64, 64);
  return new THREE.CanvasTexture(c);
}

export default function Constellation3D({ agents, tools, events, animate, onEvent }: {
  agents: GraphAgent[]; tools: string[]; events: GraphEvent[]; animate: boolean; onEvent?: (e: GraphEvent) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const labels = useRef<HTMLDivElement>(null);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    const el = host.current, lab = labels.current;
    if (!el || !lab) return;
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setClearColor(0x000000, 0);
    el.appendChild(renderer.domElement);
    renderer.domElement.setAttribute("aria-hidden", "true");

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x060a13, 0.026);
    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    camera.position.set(0, 4.2, 12.5);
    camera.lookAt(0, 0, 0);
    const world = new THREE.Group();
    world.rotation.x = 0.08;
    scene.add(world);
    const disposables: { dispose: () => void }[] = [];
    const keep = <T extends { dispose: () => void }>(x: T) => (disposables.push(x), x);
    const glow = keep(glowTexture());

    // stars
    const starPos = new Float32Array(600 * 3);
    for (let i = 0; i < 600; i++) {
      const r = 18 + Math.random() * 16, t = Math.random() * Math.PI * 2, p = Math.acos(2 * Math.random() - 1);
      starPos.set([r * Math.sin(p) * Math.cos(t), r * Math.cos(p) * 0.6, r * Math.sin(p) * Math.sin(t)], i * 3);
    }
    const starGeo = keep(new THREE.BufferGeometry());
    starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
    scene.add(new THREE.Points(starGeo, keep(new THREE.PointsMaterial({ color: 0x8794ae, size: 0.05, transparent: true, opacity: 0.55 }))));

    // the gate
    const gate = new THREE.Mesh(keep(new THREE.IcosahedronGeometry(1.05, 1)),
      keep(new THREE.MeshBasicMaterial({ color: 0x22d3ee, wireframe: true, transparent: true, opacity: 0.55 })));
    const core = new THREE.Mesh(keep(new THREE.IcosahedronGeometry(0.55, 0)), keep(new THREE.MeshBasicMaterial({ color: 0x0e3a4a })));
    const gateHalo = new THREE.Sprite(keep(new THREE.SpriteMaterial({ map: glow, color: 0x22d3ee, transparent: true, opacity: 0.35, blending: THREE.AdditiveBlending, depthWrite: false })));
    gateHalo.scale.setScalar(4.2);
    world.add(gate, core, gateHalo);

    // rings for agents and tools
    const agentPos = new Map<string, THREE.Vector3>(), toolPos = new Map<string, THREE.Vector3>();
    const labelEls: { el: HTMLDivElement; pos: THREE.Vector3 }[] = [];
    const lineMat = keep(new THREE.LineBasicMaterial({ color: 0x5b6b8c, transparent: true, opacity: 0.16 }));
    const addLabel = (text: string, pos: THREE.Vector3, cls: string) => {
      const d = document.createElement("div");
      d.className = cls;
      d.textContent = text;
      lab.appendChild(d);
      labelEls.push({ el: d, pos });
    };
    agents.forEach((a, i) => {
      const ang = (i / Math.max(agents.length, 1)) * Math.PI * 2 + 0.4;
      const p = new THREE.Vector3(Math.cos(ang) * 4.1, 0.55, Math.sin(ang) * 4.1);
      agentPos.set(a.id, p);
      const col = new THREE.Color(MODE_COLOR[a.mode]);
      const node = new THREE.Mesh(keep(new THREE.SphereGeometry(0.32, 24, 16)), keep(new THREE.MeshBasicMaterial({ color: col })));
      node.position.copy(p);
      const halo = new THREE.Sprite(keep(new THREE.SpriteMaterial({ map: glow, color: col, transparent: true, opacity: 0.5, blending: THREE.AdditiveBlending, depthWrite: false })));
      halo.position.copy(p);
      halo.scale.setScalar(1.7);
      const arc = Math.max(0.02, (a.percent / 100) * Math.PI * 2);
      const ring = new THREE.Mesh(keep(new THREE.TorusGeometry(0.58, 0.035, 8, 64, arc)), keep(new THREE.MeshBasicMaterial({ color: col })));
      ring.position.copy(p);
      ring.lookAt(camera.position);
      const track = new THREE.Mesh(keep(new THREE.TorusGeometry(0.58, 0.018, 8, 64)), keep(new THREE.MeshBasicMaterial({ color: 0x2b3a5e })));
      track.position.copy(p);
      track.lookAt(camera.position);
      world.add(node, halo, ring, track,
        new THREE.Line(keep(new THREE.BufferGeometry().setFromPoints([p, new THREE.Vector3()])), lineMat));
      addLabel(`${agentName(a.id)} · ${Math.round(a.percent)}%`, p.clone().add(new THREE.Vector3(0, 0.85, 0)), "cg-label cg-label-agent");
    });
    tools.forEach((t, i) => {
      const ang = (i / Math.max(tools.length, 1)) * Math.PI * 2;
      const p = new THREE.Vector3(Math.cos(ang) * 7.2, -0.7, Math.sin(ang) * 7.2);
      toolPos.set(t, p);
      const node = new THREE.Mesh(keep(new THREE.OctahedronGeometry(0.2)), keep(new THREE.MeshBasicMaterial({ color: 0xc3cee0 })));
      node.position.copy(p);
      world.add(node, new THREE.Line(keep(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(), p])), lineMat));
      addLabel(t, p.clone().add(new THREE.Vector3(0, -0.5, 0)), "cg-label cg-label-tool");
    });

    // pulses
    type Pulse = { s: THREE.Sprite; e: GraphEvent; a: THREE.Vector3; b: THREE.Vector3; t: number };
    const pulses: Pulse[] = [];
    const pulseGeoMat = (color: string) => keep(new THREE.SpriteMaterial({ map: glow, color: new THREE.Color(color), transparent: true, blending: THREE.AdditiveBlending, depthWrite: false }));
    const mats: Record<Action, THREE.SpriteMaterial> = { ALLOW: pulseGeoMat(ACTION_COLOR.ALLOW), REQUIRE_APPROVAL: pulseGeoMat(ACTION_COLOR.REQUIRE_APPROVAL), BLOCK: pulseGeoMat(ACTION_COLOR.BLOCK) };
    let cursor = 0, lastSpawn = 0;
    const spawn = () => {
      if (!events.length) return;
      const e = events[cursor % events.length];
      cursor++;
      const a = agentPos.get(e.agent), b = toolPos.get(e.tool);
      if (!a || !b) return;
      const s = new THREE.Sprite(mats[e.action].clone());
      s.scale.setScalar(0.55);
      world.add(s);
      pulses.push({ s, e, a, b, t: 0 });
      onEventRef.current?.(e);
    };
    const origin = new THREE.Vector3();
    const step = (p: Pulse, dt: number): boolean => {
      p.t += dt;
      const m = p.s.material as THREE.SpriteMaterial;
      if (p.t < 0.8) { p.s.position.lerpVectors(p.a, origin, p.t / 0.8); return true; }
      if (p.e.action === "BLOCK") {
        const k = (p.t - 0.8) / 0.5;
        p.s.position.copy(origin);
        p.s.scale.setScalar(0.55 + k * 2.6);
        m.opacity = Math.max(0, 1 - k);
        return k < 1;
      }
      const hold = p.e.action === "REQUIRE_APPROVAL" ? 0.55 : 0;
      if (p.t < 0.8 + hold) { p.s.position.copy(origin); m.opacity = 0.6 + 0.4 * Math.sin(p.t * 18); return true; }
      const k = (p.t - 0.8 - hold) / 0.8;
      p.s.position.lerpVectors(origin, p.b, Math.min(1, k));
      m.opacity = k > 0.85 ? Math.max(0, (1 - k) / 0.15) : 1;
      return k < 1;
    };

    // interaction: drag to turn, arrow keys when the frame has focus
    let dragging = false, lastX = 0, spin = 0, idle = 0;
    const down = (e: PointerEvent) => { dragging = true; lastX = e.clientX; idle = 0; };
    const move = (e: PointerEvent) => { if (!dragging) return; world.rotation.y += (e.clientX - lastX) * 0.006; lastX = e.clientX; };
    const up = () => { dragging = false; };
    const key = (e: KeyboardEvent) => { if (e.key === "ArrowLeft") world.rotation.y -= 0.12; if (e.key === "ArrowRight") world.rotation.y += 0.12; };
    el.addEventListener("pointerdown", down);
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    el.addEventListener("keydown", key);

    const resize = () => {
      const w = el.clientWidth, h = el.clientHeight;
      renderer.setSize(w, h, false);
      renderer.domElement.style.width = "100%";
      renderer.domElement.style.height = "100%";
      camera.aspect = w / Math.max(h, 1);
      camera.position.z = w < 640 ? 16 : 12.5;
      camera.updateProjectionMatrix();
    };
    const ro = new ResizeObserver(resize);
    ro.observe(el);
    resize();

    const v = new THREE.Vector3();
    const placeLabels = () => {
      const w = el.clientWidth, h = el.clientHeight;
      for (const l of labelEls) {
        v.copy(l.pos).applyMatrix4(world.matrixWorld).project(camera);
        const visible = v.z < 1;
        l.el.style.transform = `translate(-50%, -50%) translate(${((v.x + 1) / 2) * w}px, ${((1 - v.y) / 2) * h}px)`;
        l.el.style.opacity = visible ? String(Math.max(0.6, 1 - (v.z - 0.9) * 6)) : "0";
      }
    };

    let raf = 0, prev = performance.now(), onScreen = true;
    const io = new IntersectionObserver(([en]) => { onScreen = en.isIntersecting; });
    io.observe(el);
    const frame = (now: number) => {
      raf = requestAnimationFrame(frame);
      if (!onScreen || document.hidden) { prev = now; return; }
      const dt = Math.min(0.05, (now - prev) / 1000);
      prev = now;
      idle += dt;
      if (!dragging && idle > 1.5) { spin = Math.min(spin + dt * 0.02, 0.07); world.rotation.y += spin * dt; }
      gate.rotation.y += dt * 0.25;
      gate.rotation.x += dt * 0.1;
      if (now - lastSpawn > 650) { spawn(); lastSpawn = now; }
      for (let i = pulses.length - 1; i >= 0; i--) {
        if (!step(pulses[i], dt)) { world.remove(pulses[i].s); (pulses[i].s.material as THREE.Material).dispose(); pulses.splice(i, 1); }
      }
      renderer.render(scene, camera);
      placeLabels();
    };
    if (animate) raf = requestAnimationFrame(frame);
    else { renderer.render(scene, camera); placeLabels(); }

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      io.disconnect();
      el.removeEventListener("pointerdown", down);
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      el.removeEventListener("keydown", key);
      pulses.forEach((p) => (p.s.material as THREE.Material).dispose());
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
      renderer.domElement.remove();
      lab.replaceChildren();
    };
  }, [agents, tools, events, animate]);

  return (
    <div ref={host} tabIndex={0} className="relative h-full w-full cursor-grab touch-pan-y outline-none active:cursor-grabbing"
      aria-label="3D view of agents, tools and the gate. Drag or use the arrow keys to turn it.">
      <div ref={labels} className="pointer-events-none absolute inset-0 overflow-hidden" />
    </div>
  );
}
