import React, { useEffect, useRef, useState } from 'react';
import {
  ACESFilmicToneMapping,
  BoxGeometry,
  BufferGeometry,
  CanvasTexture,
  Color,
  CylinderGeometry,
  DirectionalLight,
  DoubleSide,
  ExtrudeGeometry,
  Group,
  HemisphereLight,
  InstancedMesh,
  Material,
  MathUtils,
  Mesh,
  MeshBasicMaterial,
  MeshPhysicalMaterial,
  MeshStandardMaterial,
  Object3D,
  PMREMGenerator,
  Path,
  PerspectiveCamera,
  PlaneGeometry,
  PointLight,
  Raycaster,
  SRGBColorSpace,
  Scene,
  Shape,
  Texture,
  Vector2,
  WebGLRenderTarget,
  WebGLRenderer,
} from 'three';
import { HoneynetCoreFallback } from './HoneynetCoreFallback';

export interface HoneynetCore3DProps {
  /** Continuous normalized scroll progress 0..1 across Hero -> Stage 04 */
  scrollProgressRef: React.MutableRefObject<number>;
  /** Current discrete stage 0 (Hero) .. 4 (Investigation) for fallback & HUD */
  activeStage: number;
  /** Optional className for sizing */
  className?: string;
}

type LayerKey = 'glass' | 'housing' | 'sensor' | 'core' | 'pcb' | 'base';

const LAYER_LABELS: Record<LayerKey, string> = {
  glass: 'Protective Smoked Glass',
  housing: 'Matte Graphite Housing',
  sensor: 'Honeycomb Sensor Array',
  core: 'Central Intelligence Core',
  pcb: 'Precision Circuit Board',
  base: 'Isolated Base Assembly',
};

function detectWebGLSupport(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return Boolean(canvas.getContext('webgl2') || canvas.getContext('webgl'));
  } catch {
    return false;
  }
}

function createHexShape(radius: number, innerRadius?: number): Shape {
  const shape = new Shape();
  for (let i = 0; i < 6; i++) {
    const angle = (Math.PI / 3) * i - Math.PI / 6;
    const x = Math.cos(angle) * radius;
    const y = Math.sin(angle) * radius;
    if (i === 0) shape.moveTo(x, y);
    else shape.lineTo(x, y);
  }
  shape.closePath();

  if (innerRadius && innerRadius > 0 && innerRadius < radius) {
    const hole = new Path();
    for (let i = 0; i < 6; i++) {
      const angle = (Math.PI / 3) * i - Math.PI / 6;
      const x = Math.cos(angle) * innerRadius;
      const y = Math.sin(angle) * innerRadius;
      if (i === 0) hole.moveTo(x, y);
      else hole.lineTo(x, y);
    }
    hole.closePath();
    shape.holes.push(hole);
  }
  return shape;
}

function createCircuitTexture(): CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#09090b';
    ctx.fillRect(0, 0, 512, 512);

    ctx.strokeStyle = 'rgba(255, 255, 255, 0.03)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 512; i += 16) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i, 512);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, i);
      ctx.lineTo(512, i);
      ctx.stroke();
    }

    const cx = 256;
    const cy = 256;
    for (let r = 46; r <= 212; r += 26) {
      ctx.strokeStyle = r % 52 === 46 ? 'rgba(255, 157, 0, 0.52)' : 'rgba(69, 217, 232, 0.22)';
      ctx.lineWidth = r % 52 === 46 ? 1.8 : 1.0;
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const a = (Math.PI / 3) * i - Math.PI / 6;
        const x = cx + Math.cos(a) * r;
        const y = cy + Math.sin(a) * r;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.closePath();
      ctx.stroke();
    }

    for (let i = 0; i < 12; i++) {
      const a = (Math.PI / 6) * i;
      ctx.strokeStyle = i % 2 === 0 ? 'rgba(255, 157, 0, 0.45)' : 'rgba(140, 140, 150, 0.2)';
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(a) * 36, cy + Math.sin(a) * 36);
      ctx.lineTo(cx + Math.cos(a) * 212, cy + Math.sin(a) * 212);
      ctx.stroke();

      ctx.fillStyle = i % 2 === 0 ? '#D98200' : '#3B8A96';
      ctx.beginPath();
      ctx.arc(cx + Math.cos(a) * 184, cy + Math.sin(a) * 184, 2.5, 0, Math.PI * 2);
      ctx.fill();
    }
  }
  const tex = new CanvasTexture(canvas);
  tex.colorSpace = SRGBColorSpace;
  tex.anisotropy = 4;
  return tex;
}

function createCoreSymbolTexture(): CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#0d0d0f';
    ctx.fillRect(0, 0, 256, 256);

    const drawHex = (r: number, color: string, lw: number) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = lw;
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const a = (Math.PI / 3) * i - Math.PI / 2;
        const x = 128 + Math.cos(a) * r;
        const y = 128 + Math.sin(a) * r;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.closePath();
      ctx.stroke();
    };

    drawHex(96, 'rgba(255, 157, 0, 0.35)', 2);
    drawHex(62, '#FF9D00', 4);
    drawHex(32, 'rgba(255, 190, 85, 0.8)', 2.5);

    ctx.fillStyle = '#FF9D00';
    ctx.beginPath();
    ctx.arc(128, 128, 9, 0, Math.PI * 2);
    ctx.fill();
  }
  const tex = new CanvasTexture(canvas);
  tex.colorSpace = SRGBColorSpace;
  tex.anisotropy = 4;
  return tex;
}

function createEngravingTexture(text: string): CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 96;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#18181b';
    ctx.fillRect(0, 0, 512, 96);
    ctx.fillStyle = '#9c6208';
    ctx.fillRect(28, 41, 14, 14);
    ctx.fillStyle = '#8b8b92';
    ctx.font = '600 26px "IBM Plex Mono", ui-monospace, monospace';
    ctx.textBaseline = 'middle';
    ctx.fillText(text, 56, 49);
  }
  const tex = new CanvasTexture(canvas);
  tex.colorSpace = SRGBColorSpace;
  return tex;
}

function createContactShadowTexture(): CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(128, 128, 10, 128, 128, 122);
    grad.addColorStop(0, 'rgba(0, 0, 0, 0.85)');
    grad.addColorStop(0.55, 'rgba(0, 0, 0, 0.36)');
    grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 256, 256);
  }
  return new CanvasTexture(canvas);
}

/** Build a dark, controlled product-photography studio environment with crisp metallic edge separation. */
function buildDarkStudioEnv(pmrem: PMREMGenerator): WebGLRenderTarget {
  const envScene = new Scene();
  envScene.background = new Color(0x111318);

  const softWarmStrip = new Mesh(
    new PlaneGeometry(10, 3.2),
    new MeshBasicMaterial({ color: new Color(0xffe8c8).multiplyScalar(1.8), side: DoubleSide }),
  );
  softWarmStrip.position.set(5, 5.5, 4.5);
  softWarmStrip.lookAt(0, 0, 0);
  envScene.add(softWarmStrip);

  const coolRimStrip = new Mesh(
    new PlaneGeometry(9, 2.4),
    new MeshBasicMaterial({ color: new Color(0x5b9bd5).multiplyScalar(1.25), side: DoubleSide }),
  );
  coolRimStrip.position.set(-6, 3.2, -4.5);
  coolRimStrip.lookAt(0, 0, 0);
  envScene.add(coolRimStrip);

  const frontFillStrip = new Mesh(
    new PlaneGeometry(9, 2.6),
    new MeshBasicMaterial({ color: new Color(0x4a505e).multiplyScalar(1.35), side: DoubleSide }),
  );
  frontFillStrip.position.set(-3.5, 1.5, 6);
  frontFillStrip.lookAt(0, 0, 0);
  envScene.add(frontFillStrip);

  const target = pmrem.fromScene(envScene, 0.05);
  softWarmStrip.geometry.dispose();
  (softWarmStrip.material as Material).dispose();
  coolRimStrip.geometry.dispose();
  (coolRimStrip.material as Material).dispose();
  frontFillStrip.geometry.dispose();
  (frontFillStrip.material as Material).dispose();
  return target;
}

export const HoneynetCore3D: React.FC<HoneynetCore3DProps> = ({
  scrollProgressRef,
  activeStage,
  className = '',
}) => {
  const mountRef = useRef<HTMLDivElement>(null);
  const [paused, setPaused] = useState(false);
  const [contextLost, setContextLost] = useState(false);
  const [isReady, setIsReady] = useState(false);
  const [hoveredLayer, setHoveredLayer] = useState<LayerKey | null>(null);
  const [webglUnsupported] = useState(() => !detectWebGLSupport());
  const pausedRef = useRef(false);
  const resetSignalRef = useRef(0);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    if (webglUnsupported) return;
    const container = mountRef.current;
    if (!container) return;

    let renderer: WebGLRenderer;
    try {
      renderer = new WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      return;
    }

    const isMobile = window.innerWidth < 768;
    const reducedMedia = window.matchMedia('(prefers-reduced-motion: reduce)');
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, isMobile ? 1.5 : 2));
    renderer.setSize(container.clientWidth || 640, container.clientHeight || 560);
    renderer.toneMapping = ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.18;
    renderer.outputColorSpace = SRGBColorSpace;
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.touchAction = 'pan-y';
    container.appendChild(renderer.domElement);

    const scene = new Scene();
    const pmrem = new PMREMGenerator(renderer);
    const envTarget = buildDarkStudioEnv(pmrem);
    scene.environment = envTarget.texture;

    // Three-quarter product camera, ~15% smaller apparent model scale for generous framing
    const camera = new PerspectiveCamera(
      34,
      (container.clientWidth || 640) / (container.clientHeight || 560),
      0.1,
      50,
    );
    camera.position.set(0, 2.35, 7.25);
    camera.lookAt(0, 0, 0);

    // Controlled studio lighting with crisp metallic edge separation
    const hemiLight = new HemisphereLight(0x525a68, 0x121316, 0.9);
    scene.add(hemiLight);

    const keyLight = new DirectionalLight(0xfff1dc, 2.3);
    keyLight.position.set(4.8, 6.2, 4.4);
    scene.add(keyLight);

    const rimLight = new DirectionalLight(0x5896c8, 1.25);
    rimLight.position.set(-5.2, 2.6, -4.4);
    scene.add(rimLight);

    const fillLight = new DirectionalLight(0xffb35c, 0.65);
    fillLight.position.set(-3.4, 0.4, 4.2);
    scene.add(fillLight);

    const coreLight = new PointLight(0xff9d00, 1.9, 3.8, 1.8);
    coreLight.position.set(0, 0.04, 0);
    scene.add(coreLight);

    const geometries: BufferGeometry[] = [];
    const materials: Material[] = [];
    const textures: Texture[] = [];

    const regGeo = <T extends BufferGeometry>(g: T): T => { geometries.push(g); return g; };
    const regMat = <T extends Material>(m: T): T => { materials.push(m); return m; };
    const regTex = <T extends Texture>(t: T): T => { textures.push(t); return t; };

    // Matte graphite aluminum & anodized steel materials
    const matteGraphiteMat = regMat(
      new MeshStandardMaterial({ color: 0x32353b, metalness: 0.72, roughness: 0.36 }),
    );
    const deepChassisMat = regMat(
      new MeshStandardMaterial({ color: 0x1b1d21, metalness: 0.82, roughness: 0.34 }),
    );
    const machinedSteelMat = regMat(
      new MeshStandardMaterial({ color: 0x626670, metalness: 0.84, roughness: 0.26 }),
    );
    const darkSmokedGlassMat = regMat(
      new MeshPhysicalMaterial({
        color: 0x080a0d,
        metalness: 0.08,
        roughness: 0.08,
        transparent: true,
        opacity: 0.28,
        clearcoat: 0.85,
        clearcoatRoughness: 0.12,
        ior: 1.48,
        reflectivity: 0.7,
        depthWrite: false,
      }),
    );

    const circuitTex = regTex(createCircuitTexture());
    const pcbMat = regMat(
      new MeshStandardMaterial({
        map: circuitTex,
        emissiveMap: circuitTex,
        emissive: new Color(0xff9d00),
        emissiveIntensity: 0.5,
        metalness: 0.65,
        roughness: 0.4,
      }),
    );

    const coreSymbolTex = regTex(createCoreSymbolTexture());
    const coreDieMat = regMat(
      new MeshStandardMaterial({
        map: coreSymbolTex,
        emissiveMap: coreSymbolTex,
        emissive: new Color(0xff9d00),
        emissiveIntensity: 1.05,
        metalness: 0.7,
        roughness: 0.28,
      }),
    );

    const rootGroup = new Group();
    scene.add(rootGroup);

    const tagLayer = (obj: Object3D, layer: LayerKey) => {
      obj.userData.layerKey = layer;
      obj.traverse((child) => {
        child.userData.layerKey = layer;
      });
    };

    // ------------------------------------------------------------------
    // LAYER 6 — Isolated Base Assembly (Seated flush, no floating pins)
    // ------------------------------------------------------------------
    const baseGroup = new Group();
    const baseGeo = regGeo(
      new ExtrudeGeometry(createHexShape(1.88), {
        depth: 0.18,
        bevelEnabled: true,
        bevelThickness: 0.03,
        bevelSize: 0.03,
        bevelSegments: 3,
      }),
    );
    baseGeo.rotateX(-Math.PI / 2);
    const baseMesh = new Mesh(baseGeo, deepChassisMat);
    baseMesh.position.y = -0.36;
    baseGroup.add(baseMesh);

    const baseStepGeo = regGeo(
      new ExtrudeGeometry(createHexShape(1.56), {
        depth: 0.08,
        bevelEnabled: true,
        bevelThickness: 0.015,
        bevelSize: 0.015,
        bevelSegments: 2,
      }),
    );
    baseStepGeo.rotateX(-Math.PI / 2);
    const baseStep = new Mesh(baseStepGeo, matteGraphiteMat);
    baseStep.position.y = -0.18;
    baseGroup.add(baseStep);

    // 6 machined steel corner alignment posts (seated inside base)
    const postGeo = regGeo(new CylinderGeometry(0.045, 0.055, 0.18, 6));
    for (let i = 0; i < 6; i++) {
      const a = (Math.PI / 3) * i;
      const post = new Mesh(postGeo, machinedSteelMat);
      post.position.set(Math.cos(a) * 1.62, -0.14, Math.sin(a) * 1.62);
      baseGroup.add(post);
    }

    // Recessed side I/O port block
    const ioGeo = regGeo(new BoxGeometry(0.46, 0.08, 0.06));
    const ioPort = new Mesh(ioGeo, machinedSteelMat);
    ioPort.position.set(0, -0.26, 1.62);
    baseGroup.add(ioPort);

    tagLayer(baseGroup, 'base');
    rootGroup.add(baseGroup);

    // ------------------------------------------------------------------
    // LAYER 5 — Precision Circuit Board
    // ------------------------------------------------------------------
    const pcbGroup = new Group();
    const pcbGeo = regGeo(
      new ExtrudeGeometry(createHexShape(1.42), {
        depth: 0.045,
        bevelEnabled: true,
        bevelThickness: 0.008,
        bevelSize: 0.008,
        bevelSegments: 2,
      }),
    );
    pcbGeo.rotateX(-Math.PI / 2);
    const pcbMesh = new Mesh(pcbGeo, pcbMat);
    pcbMesh.position.y = -0.11;
    pcbGroup.add(pcbMesh);
    tagLayer(pcbGroup, 'pcb');
    rootGroup.add(pcbGroup);

    // ------------------------------------------------------------------
    // LAYER 4 — Central Intelligence Processing Core
    // ------------------------------------------------------------------
    const coreGroup = new Group();
    const coreDieGeo = regGeo(
      new ExtrudeGeometry(createHexShape(0.68), {
        depth: 0.09,
        bevelEnabled: true,
        bevelThickness: 0.02,
        bevelSize: 0.02,
        bevelSegments: 2,
      }),
    );
    coreDieGeo.rotateX(-Math.PI / 2);
    const coreDie = new Mesh(coreDieGeo, coreDieMat);
    coreDie.position.y = -0.05;
    coreGroup.add(coreDie);

    const coreCollarGeo = regGeo(
      new ExtrudeGeometry(createHexShape(0.84, 0.72), {
        depth: 0.07,
        bevelEnabled: true,
        bevelThickness: 0.012,
        bevelSize: 0.012,
        bevelSegments: 2,
      }),
    );
    coreCollarGeo.rotateX(-Math.PI / 2);
    const coreCollar = new Mesh(coreCollarGeo, machinedSteelMat);
    coreCollar.position.y = -0.04;
    coreGroup.add(coreCollar);
    coreGroup.add(coreLight);
    tagLayer(coreGroup, 'core');
    rootGroup.add(coreGroup);

    // ------------------------------------------------------------------
    // LAYER 3 — Deep Black Recessed Honeycomb Sensor Array (37 Cells)
    // ------------------------------------------------------------------
    const sensorArrayGroup = new Group();
    const coords: Array<{ q: number; r: number; dist: number }> = [];
    for (let q = -3; q <= 3; q++) {
      for (let r = -3; r <= 3; r++) {
        if (Math.abs(q + r) <= 3) {
          const dist = Math.max(Math.abs(q), Math.abs(r), Math.abs(q + r));
          coords.push({ q, r, dist });
        }
      }
    }

    const cellSize = 0.2;
    const hexCellGeo = regGeo(
      new ExtrudeGeometry(createHexShape(cellSize * 0.92, cellSize * 0.7), {
        depth: 0.14,
        bevelEnabled: true,
        bevelThickness: 0.01,
        bevelSize: 0.01,
        bevelSegments: 2,
      }),
    );
    hexCellGeo.rotateX(-Math.PI / 2);

    const cellFloorGeo = regGeo(new CylinderGeometry(cellSize * 0.45, cellSize * 0.45, 0.03, 6));
    const cellFrameMesh = new InstancedMesh(hexCellGeo, deepChassisMat, coords.length);
    const cellFloorMat = regMat(
      new MeshStandardMaterial({
        color: 0x0b0b0d,
        emissive: new Color(0xff9d00),
        emissiveIntensity: 0.9,
        metalness: 0.45,
        roughness: 0.35,
      }),
    );
    const cellFloorMesh = new InstancedMesh(cellFloorGeo, cellFloorMat, coords.length);

    const dummy = new Object3D();
    const activeFlags: boolean[] = [];

    coords.forEach(({ q, r, dist }, idx) => {
      const x = cellSize * Math.sqrt(3) * (q + r / 2);
      const z = cellSize * 1.5 * r;
      dummy.position.set(x, 0.04, z);
      dummy.rotation.set(0, 0, 0);
      dummy.scale.set(1, 1, 1);
      dummy.updateMatrix();
      cellFrameMesh.setMatrixAt(idx, dummy.matrix);

      dummy.position.set(x, 0.065, z);
      dummy.updateMatrix();
      cellFloorMesh.setMatrixAt(idx, dummy.matrix);

      // Selective illumination: only center + 6 symmetric outer nodes (~19% lit, 81% deep black)
      const isActive =
        dist === 0 ||
        (dist === 2 && ((q === 2 && r === 0) || (q === -2 && r === 0) || (q === 0 && r === 2) || (q === 0 && r === -2) || (q === 2 && r === -2) || (q === -2 && r === 2)));
      activeFlags.push(isActive);
      const c = isActive ? new Color(0xd97a00) : new Color(0x09090b);
      cellFloorMesh.setColorAt(idx, c);
    });
    cellFrameMesh.instanceMatrix.needsUpdate = true;
    cellFloorMesh.instanceMatrix.needsUpdate = true;
    if (cellFloorMesh.instanceColor) cellFloorMesh.instanceColor.needsUpdate = true;

    sensorArrayGroup.add(cellFrameMesh);
    sensorArrayGroup.add(cellFloorMesh);
    tagLayer(sensorArrayGroup, 'sensor');
    rootGroup.add(sensorArrayGroup);

    // ------------------------------------------------------------------
    // LAYER 2 — Matte Graphite Outer Housing (Flush side walls & vents)
    // ------------------------------------------------------------------
    const outerHousingGroup = new Group();
    const shroudGeo = regGeo(
      new ExtrudeGeometry(createHexShape(1.88, 1.46), {
        depth: 0.42,
        bevelEnabled: true,
        bevelThickness: 0.035,
        bevelSize: 0.03,
        bevelSegments: 3,
      }),
    );
    shroudGeo.rotateX(-Math.PI / 2);
    const shroudMesh = new Mesh(shroudGeo, matteGraphiteMat);
    shroudMesh.position.y = -0.18;
    outerHousingGroup.add(shroudMesh);

    // Flush-mounted titanium hex screws on top bezel + side cooling louvers
    const screwGeo = regGeo(new CylinderGeometry(0.038, 0.038, 0.025, 6));
    const louverGeo = regGeo(new BoxGeometry(0.18, 0.035, 0.03));
    for (let i = 0; i < 6; i++) {
      const a = (Math.PI / 3) * i;
      const screw = new Mesh(screwGeo, machinedSteelMat);
      screw.position.set(Math.cos(a) * 1.66, 0.255, Math.sin(a) * 1.66);
      outerHousingGroup.add(screw);

      const faceAngle = a + Math.PI / 6;
      for (const rowY of [-0.04, 0.04]) {
        const louver = new Mesh(louverGeo, deepChassisMat);
        louver.position.set(Math.cos(faceAngle) * 1.63, rowY, Math.sin(faceAngle) * 1.63);
        louver.rotation.y = -faceAngle + Math.PI / 2;
        outerHousingGroup.add(louver);
      }
    }

    const brandTex = regTex(createEngravingTexture('HONEYNET // CORE'));
    const brandMat = regMat(new MeshStandardMaterial({ map: brandTex, metalness: 0.72, roughness: 0.42 }));
    const brandPlateGeo = regGeo(new BoxGeometry(0.92, 0.14, 0.02));
    const brandPlate = new Mesh(brandPlateGeo, brandMat);
    brandPlate.position.set(0, 0.03, 1.64);
    outerHousingGroup.add(brandPlate);

    tagLayer(outerHousingGroup, 'housing');
    rootGroup.add(outerHousingGroup);

    // ------------------------------------------------------------------
    // LAYER 1 — Dark Smoked Glass Top Enclosure (Flush in housing bezel)
    // ------------------------------------------------------------------
    const glassGroup = new Group();
    const glassPlateGeo = regGeo(
      new ExtrudeGeometry(createHexShape(1.44), {
        depth: 0.045,
        bevelEnabled: true,
        bevelThickness: 0.012,
        bevelSize: 0.012,
        bevelSegments: 2,
      }),
    );
    glassPlateGeo.rotateX(-Math.PI / 2);
    const glassPlate = new Mesh(glassPlateGeo, darkSmokedGlassMat);
    glassPlate.position.y = 0.205;
    glassGroup.add(glassPlate);

    const glassRimGeo = regGeo(
      new ExtrudeGeometry(createHexShape(1.48, 1.42), {
        depth: 0.055,
        bevelEnabled: true,
        bevelThickness: 0.008,
        bevelSize: 0.008,
        bevelSegments: 2,
      }),
    );
    glassRimGeo.rotateX(-Math.PI / 2);
    const glassRim = new Mesh(glassRimGeo, machinedSteelMat);
    glassRim.position.y = 0.20;
    glassGroup.add(glassRim);

    tagLayer(glassGroup, 'glass');
    rootGroup.add(glassGroup);

    // Contact shadow plane directly beneath assembled base
    const shadowTex = regTex(createContactShadowTexture());
    const shadowMat = regMat(new MeshBasicMaterial({ map: shadowTex, transparent: true, depthWrite: false }));
    const shadowPlane = new Mesh(regGeo(new PlaneGeometry(5.0, 5.0)), shadowMat);
    shadowPlane.rotation.x = -Math.PI / 2;
    shadowPlane.position.y = -0.78;
    scene.add(shadowPlane);

    // Raycaster & Interaction State
    const raycaster = new Raycaster();
    const pointerNdc = new Vector2();
    let pointerInside = false;
    let raycastDirty = false;
    let currentHoveredLayer: LayerKey | null = null;
    let hoveredCellIdx: number | null = null;

    const hoverOffsets: Record<LayerKey, number> = {
      glass: 0,
      housing: 0,
      sensor: 0,
      core: 0,
      pcb: 0,
      base: 0,
    };

    let targetYaw = -0.52;
    let targetPitch = 0.16;
    let currentYaw = targetYaw;
    let currentPitch = targetPitch;
    let velYaw = 0;
    let velPitch = 0;
    let pointerX = 0;
    let pointerY = 0;
    let dragging = false;
    let lastClientX = 0;
    let lastClientY = 0;
    let dampedScroll = scrollProgressRef.current;
    let lastResetSignal = resetSignalRef.current;

    const canvas = renderer.domElement;

    const onPointerDown = (e: PointerEvent) => {
      dragging = true;
      lastClientX = e.clientX;
      lastClientY = e.clientY;
      velYaw = 0;
      velPitch = 0;
      canvas.setPointerCapture(e.pointerId);
    };

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        pointerX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
        pointerY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
        pointerNdc.x = pointerX;
        pointerNdc.y = -pointerY;
        pointerInside = true;
        raycastDirty = e.pointerType !== 'touch';
      }
      if (!dragging) return;
      const dx = e.clientX - lastClientX;
      const dy = e.clientY - lastClientY;
      lastClientX = e.clientX;
      lastClientY = e.clientY;
      velYaw = dx * 0.008;
      velPitch = dy * 0.006;
      targetYaw += velYaw;
      targetPitch = MathUtils.clamp(targetPitch + velPitch, -0.45, 0.65);
    };

    const onPointerUp = (e: PointerEvent) => {
      if (!dragging) return;
      dragging = false;
      if (canvas.hasPointerCapture(e.pointerId)) {
        canvas.releasePointerCapture(e.pointerId);
      }
    };

    const onPointerLeave = () => {
      pointerInside = false;
      raycastDirty = false;
      hoveredCellIdx = null;
      if (currentHoveredLayer !== null) {
        currentHoveredLayer = null;
        setHoveredLayer(null);
      }
    };

    canvas.addEventListener('pointerdown', onPointerDown);
    canvas.addEventListener('pointermove', onPointerMove);
    canvas.addEventListener('pointerup', onPointerUp);
    canvas.addEventListener('pointercancel', onPointerUp);
    canvas.addEventListener('pointerleave', onPointerLeave);

    let inViewport = true;
    const observer = new IntersectionObserver(
      ([entry]) => { inViewport = entry.isIntersecting; },
      { threshold: 0.02 },
    );
    observer.observe(container);

    const onResize = () => {
      const w = container.clientWidth || 640;
      const h = container.clientHeight || 560;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    const resizeObserver = new ResizeObserver(onResize);
    resizeObserver.observe(container);

    const onContextLost = (e: Event) => { e.preventDefault(); setContextLost(true); };
    const onContextRestored = () => { setContextLost(false); };
    canvas.addEventListener('webglcontextlost', onContextLost);
    canvas.addEventListener('webglcontextrestored', onContextRestored);

    let rafId = 0;
    let lastTime = performance.now();
    let elapsed = 0;
    let markedReady = false;
    const tempColor = new Color();

    const renderFrame = (now: number) => {
      rafId = requestAnimationFrame(renderFrame);
      const rawDt = (now - lastTime) / 1000;
      lastTime = now;
      if (document.hidden || !inViewport) return;

      const dt = Math.min(rawDt, 0.05);
      const motionAllowed = !pausedRef.current && !reducedMedia.matches;
      if (motionAllowed) elapsed += dt;

      if (resetSignalRef.current !== lastResetSignal) {
        lastResetSignal = resetSignalRef.current;
        targetYaw = -0.52;
        targetPitch = 0.16;
        velYaw = 0;
        velPitch = 0;
      }

      if (raycastDirty && pointerInside && !dragging) {
        raycastDirty = false;
        raycaster.setFromCamera(pointerNdc, camera);
        const hits = raycaster.intersectObjects(rootGroup.children, true);
        const hit = hits[0];
        const nextLayer = (hit?.object?.userData?.layerKey as LayerKey | undefined) ?? null;
        hoveredCellIdx =
          hit && (hit.object === cellFloorMesh || hit.object === cellFrameMesh) && typeof hit.instanceId === 'number'
            ? hit.instanceId
            : null;
        if (nextLayer !== currentHoveredLayer) {
          currentHoveredLayer = nextLayer;
          setHoveredLayer(nextLayer);
        }
      }

      const targetScroll = MathUtils.clamp(scrollProgressRef.current, 0, 1);
      dampedScroll += (targetScroll - dampedScroll) * Math.min(1, dt * 6.5);

      const explodeEnvelope =
        dampedScroll < 0.82
          ? MathUtils.smoothstep(dampedScroll, 0.08, 0.65)
          : 1 - MathUtils.smoothstep(dampedScroll, 0.82, 0.98);

      const stage2Focus =
        MathUtils.smoothstep(dampedScroll, 0.28, 0.45) *
        (1 - MathUtils.smoothstep(dampedScroll, 0.68, 0.86));
      const stage3Focus =
        MathUtils.smoothstep(dampedScroll, 0.55, 0.72) *
        (1 - MathUtils.smoothstep(dampedScroll, 0.84, 0.98));

      const hoverSpeed = Math.min(1, dt * 10);
      const keys: LayerKey[] = ['glass', 'housing', 'sensor', 'core', 'pcb', 'base'];
      for (const k of keys) {
        const goal = currentHoveredLayer === k ? (k === 'base' || k === 'pcb' ? -0.1 : 0.1) : 0;
        hoverOffsets[k] += (goal - hoverOffsets[k]) * hoverSpeed;
      }

      // 6-layer physically separated exploded assembly
      glassGroup.position.y = explodeEnvelope * 1.24 + hoverOffsets.glass;
      outerHousingGroup.position.y = explodeEnvelope * 0.76 + hoverOffsets.housing;
      sensorArrayGroup.position.y = explodeEnvelope * 0.26 + hoverOffsets.sensor;
      coreGroup.position.y = explodeEnvelope * -0.12 + stage3Focus * 0.08 + hoverOffsets.core;
      pcbGroup.position.y = explodeEnvelope * -0.52 + hoverOffsets.pcb;
      baseGroup.position.y = explodeEnvelope * -0.92 + hoverOffsets.base;

      // Subtle internal amber energy
      const coreBoost = currentHoveredLayer === 'core' ? 1.0 : 0;
      coreLight.intensity = 1.6 + stage3Focus * 2.4 + coreBoost + (motionAllowed ? Math.sin(elapsed * 1.8) * 0.22 : 0);
      coreDieMat.emissiveIntensity = 0.9 + stage3Focus * 0.95 + (currentHoveredLayer === 'core' ? 0.35 : 0);
      pcbMat.emissiveIntensity = 0.4 + stage3Focus * 0.65;
      darkSmokedGlassMat.opacity = currentHoveredLayer === 'glass' ? 0.46 : 0.34;

      // Selective cell illumination
      let colorChanged = false;
      for (let i = 0; i < coords.length; i++) {
        if (hoveredCellIdx === i) {
          tempColor.setRGB(0.95, 0.62, 0.12);
          cellFloorMesh.setColorAt(i, tempColor);
          colorChanged = true;
        } else if (activeFlags[i]) {
          const pulse =
            motionAllowed && (stage2Focus > 0.05 || currentHoveredLayer === 'sensor')
              ? 0.5 + 0.42 * Math.sin(elapsed * 2.8 - coords[i].dist * 1.1 + i * 0.3)
              : 0.78;
          tempColor.setRGB(0.85 * pulse, 0.48 * pulse, 0.03 * pulse);
          cellFloorMesh.setColorAt(i, tempColor);
          colorChanged = true;
        } else {
          tempColor.setRGB(0.035, 0.035, 0.045);
          cellFloorMesh.setColorAt(i, tempColor);
          colorChanged = true;
        }
      }
      if (colorChanged && cellFloorMesh.instanceColor) {
        cellFloorMesh.instanceColor.needsUpdate = true;
      }

      if (!dragging) {
        targetYaw += velYaw;
        targetPitch = MathUtils.clamp(targetPitch + velPitch, -0.45, 0.65);
        velYaw *= Math.pow(0.06, dt);
        velPitch *= Math.pow(0.06, dt);
        if (motionAllowed) {
          targetYaw += dt * 0.11;
        }
      }

      const parallaxYaw = motionAllowed ? pointerX * 0.06 : 0;
      const parallaxPitch = motionAllowed ? pointerY * 0.04 : 0;

      currentYaw += (targetYaw + parallaxYaw - currentYaw) * Math.min(1, dt * 7.5);
      currentPitch += (targetPitch + parallaxPitch - currentPitch) * Math.min(1, dt * 7.5);

      rootGroup.rotation.y = currentYaw;
      rootGroup.rotation.x = currentPitch;

      const targetCamZ = 7.25 + explodeEnvelope * 0.75;
      const targetCamY = 2.35 - explodeEnvelope * 0.18;
      camera.position.z += (targetCamZ - camera.position.z) * Math.min(1, dt * 5.0);
      camera.position.y += (targetCamY - camera.position.y) * Math.min(1, dt * 5.0);
      camera.lookAt(0, explodeEnvelope * 0.08, 0);

      renderer.render(scene, camera);
      if (!markedReady) {
        markedReady = true;
        setIsReady(true);
      }
    };

    rafId = requestAnimationFrame(renderFrame);

    return () => {
      cancelAnimationFrame(rafId);
      observer.disconnect();
      resizeObserver.disconnect();
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointermove', onPointerMove);
      canvas.removeEventListener('pointerup', onPointerUp);
      canvas.removeEventListener('pointercancel', onPointerUp);
      canvas.removeEventListener('pointerleave', onPointerLeave);
      canvas.removeEventListener('webglcontextlost', onContextLost);
      canvas.removeEventListener('webglcontextrestored', onContextRestored);

      geometries.forEach((g) => g.dispose());
      materials.forEach((m) => m.dispose());
      textures.forEach((t) => t.dispose());
      envTarget.dispose();
      pmrem.dispose();
      renderer.dispose();
      if (canvas.parentNode === container) {
        container.removeChild(canvas);
      }
    };
  }, [scrollProgressRef, webglUnsupported]);

  if (webglUnsupported || contextLost) {
    return (
      <HoneynetCoreFallback
        activeStage={activeStage}
        reason={contextLost ? 'WebGL context paused; showing architectural schematic.' : 'Static schematic fallback active.'}
      />
    );
  }

  return (
    <div className={`hn-core-viewport ${isReady ? 'is-ready' : ''} ${className}`}>
      <div ref={mountRef} className="hn-core-canvas-host" aria-label="Interactive 3D Honeynet Core visualization" />
      <div className="hn-core-toolbar">
        <span className="hn-core-hint hn-mono">
          {hoveredLayer ? LAYER_LABELS[hoveredLayer] : 'Drag to rotate'}
        </span>
        <div className="hn-core-toolbar-btns">
          <button
            type="button"
            className="hn-core-btn"
            onClick={() => setPaused((p) => !p)}
            aria-pressed={paused}
          >
            {paused ? 'Resume' : 'Pause'}
          </button>
          <button
            type="button"
            className="hn-core-btn"
            onClick={() => {
              resetSignalRef.current += 1;
            }}
          >
            Reset
          </button>
        </div>
      </div>
    </div>
  );
};
