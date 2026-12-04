/**
 * SECURITRY v2 — Deep Space Background Engine
 * High Performance: No O(n²) loops. GPU-friendly. 60fps locked.
 * Features: Dense star field, cursor repulsion, realistic planets, meteor showers.
 */
(function () {
  'use strict';

  const canvas = document.getElementById('bg-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  let W = 0, H = 0;

  // ── Images ────────────────────────────────────────────────
  const earthImg = new Image();
  earthImg.src = '/static/images/earth_planet.png';

  const saturnImg = new Image();
  saturnImg.src = '/static/images/saturn_planet.png';

  const marsImg = new Image();
  marsImg.src = '/static/images/mars_planet.png';

  // ── State ─────────────────────────────────────────────────
  const mouse = { x: -9999, y: -9999 };
  let microstars  = [];
  let shapestars  = [];
  let planets     = [];
  let meteors     = [];
  let nextMeteor  = 0;


  // ── Resize ────────────────────────────────────────────────
  function resize() {
    W = canvas.width  = window.innerWidth;
    H = canvas.height = window.innerHeight;
    buildPlanets();
  }

  // ── Mouse ────────────────────────────────────────────────
  window.addEventListener('mousemove', function(e) {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
  }, { passive: true });

  window.addEventListener('mouseleave', function() {
    mouse.x = -9999;
    mouse.y = -9999;
  }, { passive: true });

  // ── Micro-Stars (Swirling Galaxy Arms) ───────────────────
  function buildMicroStars() {
    microstars = [];
    var count = Math.min(Math.floor((W * H) / 2000), 450);
    var colors = ['255,255,255', '220,230,255', '255,250,220', '168,85,247', '236,72,153'];
    for (var i = 0; i < count; i++) {
      var rad = Math.random() * Math.max(W, H) * 0.75 + 15;
      
      // Arrange stars in 2 main spiral arms of the galaxy
      var arm = Math.random() < 0.5 ? 0 : Math.PI;
      var ang = (rad * 0.0032) + arm + (Math.random() - 0.5) * 0.42;

      microstars.push({
        rad:   rad,
        ang:   ang,
        ox:    0,
        oy:    0,
        r:     Math.random() * 1.3 + 0.3,
        base:  Math.random() * 0.65 + 0.2,
        phase: Math.random() * Math.PI * 2,
        rotSpeed: (Math.random() * 0.0006 + 0.0003) * Math.max(0.1, (240 / (rad + 40))),
        inSpeed: (Math.random() * 0.03 + 0.015),
        color: colors[Math.floor(Math.random() * colors.length)]
      });
    }
  }

  // ── Shape-Stars ───────────────────────────────────────────
  function buildShapeStars() {
    shapestars = [];
    var count = Math.min(Math.floor((W * H) / 16000), 55);
    var colors = ['168,85,247', '236,72,153', '200,210,255', '129,140,248'];
    for (var i = 0; i < count; i++) {
      var rad = Math.random() * Math.max(W, H) * 0.7 + 100;
      shapestars.push({
        rad:   rad,
        ang:   Math.random() * Math.PI * 2,
        r:     Math.random() * 2.0 + 1.2,
        phase: Math.random() * Math.PI * 2,
        rotSpeed: (Math.random() * 0.0004 + 0.0002) * (180 / (rad + 60)),
        base:  Math.random() * 0.5 + 0.2,
        color: colors[Math.floor(Math.random() * colors.length)]
      });
    }
  }

  // ── Planets ───────────────────────────────────────────────
  function buildPlanets() {
    planets = [
      {
        name: 'saturn',
        bx: W * 0.88, by: H * 0.18, r: 88, // Larger
        drift: 0, driftSpeed: 0.00012,
        img: saturnImg,
        atmosphere: [168, 85, 247],
        moon: { r: 10, dist: 120, angle: 0, speed: 0.0022 }
      },
      {
        name: 'earth',
        bx: W * 0.08, by: H * 0.30, r: 54, // Larger
        drift: Math.PI * 0.6, driftSpeed: 0.00018,
        img: earthImg,
        atmosphere: [236, 72, 153],
        moon: null
      },
      {
        name: 'mars',
        bx: W * 0.80, by: H * 0.82, r: 46, // Larger
        drift: Math.PI * 1.2, driftSpeed: 0.00025,
        img: marsImg,
        atmosphere: [56, 189, 248],
        moon: null
      }
    ];
  }

  function drawPlanet(p, suctionT, fadeOpacity) {
    if (fadeOpacity <= 0) return;

    p.drift += p.driftSpeed;
    var cx = p.bx + Math.sin(p.drift) * 14;
    var cy = p.by + Math.cos(p.drift * 0.7) * 9;
    var r  = p.r;
    
    // Suction pull towards central singularity
    if (suctionT > 0) {
      var centerX = W / 2;
      var centerY = H / 2;
      var pullFactor = Math.pow(suctionT, 2);
      cx = cx * (1 - pullFactor) + centerX * pullFactor;
      cy = cy * (1 - pullFactor) + centerY * pullFactor;
      r = r * (1 - pullFactor);
    }

    if (r < 1) return;
    var atm = p.atmosphere;

    ctx.save();
    ctx.globalAlpha = fadeOpacity;

    // Atmosphere glow
    var ag = ctx.createRadialGradient(cx, cy, r * 0.75, cx, cy, r * 1.6);
    ag.addColorStop(0,   'rgba(0,0,0,0)');
    ag.addColorStop(0.55,'rgba(' + atm[0] + ',' + atm[1] + ',' + atm[2] + ',0.06)');
    ag.addColorStop(1.0, 'rgba(' + atm[0] + ',' + atm[1] + ',' + atm[2] + ',0.22)');
    ctx.fillStyle = ag;
    ctx.beginPath();
    ctx.arc(cx, cy, r * 1.6, 0, Math.PI * 2);
    ctx.fill();

    // Planet body
    if (p.img && p.img.complete && p.img.naturalWidth !== 0) {
      ctx.save();
      ctx.globalCompositeOperation = 'screen';
      if (p.name === 'saturn') {
        ctx.drawImage(p.img, cx - r * 1.6, cy - r * 1.2, r * 3.2, r * 2.4);
      } else {
        ctx.drawImage(p.img, cx - r, cy - r, r * 2, r * 2);
      }
      ctx.restore();
    } else {
      var bg2 = ctx.createRadialGradient(cx - r * 0.32, cy - r * 0.32, r * 0.05, cx, cy, r);
      bg2.addColorStop(0,    '#c084fc');
      bg2.addColorStop(0.35, '#9333ea');
      bg2.addColorStop(0.72, '#6b21a8');
      bg2.addColorStop(1.0,  '#3b0764');
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fillStyle = bg2;
      ctx.fill();
    }
    ctx.restore();

    // Moon
    if (p.moon && suctionT === 0) {
      var m = p.moon;
      m.angle += m.speed;
      var mx2 = cx + Math.cos(m.angle) * m.dist;
      var my2 = cy + Math.sin(m.angle) * m.dist * 0.42;
      ctx.save();
      ctx.globalAlpha = fadeOpacity;
      var mg2 = ctx.createRadialGradient(mx2 - m.r * 0.25, my2 - m.r * 0.25, 0, mx2, my2, m.r);
      mg2.addColorStop(0,   '#f3f4f6');
      mg2.addColorStop(0.6, '#9ca3af');
      mg2.addColorStop(1,   '#374151');
      ctx.fillStyle = mg2;
      ctx.beginPath();
      ctx.arc(mx2, my2, m.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
  }

  // ── Meteor Shower ─────────────────────────────────────────
  function maybeLaunchMeteor(now) {
    if (now < nextMeteor) return;
    var burst = Math.random() < 0.18;
    var count = burst ? Math.floor(Math.random() * 4 + 2) : 1;
    var colors = ['255,255,255','220,230,255','255,245,200'];
    for (var i = 0; i < count; i++) {
      var angle = Math.PI * (0.10 + Math.random() * 0.14);
      var spd   = Math.random() * 9 + 7;
      meteors.push({
        x:     Math.random() * W * 0.75 + W * 0.08,
        y:     Math.random() * H * 0.35,
        vx:    Math.cos(angle) * spd,
        vy:    Math.sin(angle) * spd,
        len:   Math.random() * 180 + 80,
        alpha: 1.0,
        decay: Math.random() * 0.016 + 0.011,
        width: Math.random() * 1.5 + 0.6,
        color: colors[Math.floor(Math.random() * colors.length)]
      });
    }
    nextMeteor = now + (burst ? 900 : Math.random() * 6000 + 2000);
  }

  function drawMeteors() {
    for (var i = meteors.length - 1; i >= 0; i--) {
      var m = meteors[i];
      var tailX = m.x - m.vx * (m.len / 18);
      var tailY = m.y - m.vy * (m.len / 18);

      ctx.save();
      var grd = ctx.createLinearGradient(m.x, m.y, tailX, tailY);
      grd.addColorStop(0,    'rgba(' + m.color + ',' + m.alpha + ')');
      grd.addColorStop(0.4,  'rgba(' + m.color + ',' + (m.alpha * 0.5) + ')');
      grd.addColorStop(1,    'rgba(' + m.color + ',0)');
      ctx.strokeStyle = grd;
      ctx.lineWidth   = m.width;
      ctx.lineCap     = 'round';
      ctx.shadowColor = 'rgba(' + m.color + ',0.9)';
      ctx.shadowBlur  = 10;
      ctx.beginPath();
      ctx.moveTo(m.x, m.y);
      ctx.lineTo(tailX, tailY);
      ctx.stroke();

      // Bright head
      ctx.shadowBlur  = 16;
      ctx.fillStyle   = 'rgba(255,255,255,' + (m.alpha * 0.95) + ')';
      ctx.beginPath();
      ctx.arc(m.x, m.y, m.width * 1.2, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      m.x += m.vx;
      m.y += m.vy;
      m.alpha -= m.decay;
      if (m.alpha <= 0 || m.x > W + 60 || m.y > H + 60) {
        meteors.splice(i, 1);
      }
    }
  }

  // ── Swirling Black Hole Core ──────────────────────────────
  function drawBlackHole(suctionT) {
    var cx = W / 2;
    var cy = H / 2;
    var normalR = Math.min(W, H) * 0.05 + 10;
    
    // Grow exponentially during suction phase
    var r = normalR;
    if (suctionT > 0) {
      r = normalR + Math.pow(suctionT, 3.5) * (Math.max(W, H) * 1.5 - normalR);
    }
    
    ctx.save();
    
    // Outer gravitational lensing glow (faint purple/indigo)
    var gLensing = ctx.createRadialGradient(cx, cy, r * 0.8, cx, cy, r * 3.5);
    gLensing.addColorStop(0, 'rgba(139,92,246,0.32)');
    gLensing.addColorStop(0.3, 'rgba(99,102,241,0.16)');
    gLensing.addColorStop(0.7, 'rgba(236,72,153,0.04)');
    gLensing.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = gLensing;
    ctx.beginPath();
    ctx.arc(cx, cy, r * 3.5, 0, Math.PI * 2);
    ctx.fill();
    
    // Swirling accretion disk
    ctx.translate(cx, cy);
    ctx.rotate(0.18);
    
    var gDiskBack = ctx.createRadialGradient(0, 0, r * 0.9, 0, 0, r * 2.8);
    gDiskBack.addColorStop(0, 'rgba(255,140,0,0.85)'); 
    gDiskBack.addColorStop(0.2, 'rgba(236,72,153,0.65)'); 
    gDiskBack.addColorStop(0.6, 'rgba(99,102,241,0.22)'); 
    gDiskBack.addColorStop(1, 'rgba(0,0,0,0)');
    
    ctx.save();
    ctx.scale(2.5, 0.42);
    ctx.fillStyle = gDiskBack;
    ctx.beginPath();
    ctx.arc(0, 0, r * 2.8, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
    
    // Event horizon black hole center
    ctx.restore();
    ctx.save();
    ctx.fillStyle = '#000000';
    ctx.beginPath();
    ctx.arc(cx, cy, r * 0.95, 0, Math.PI * 2);
    ctx.fill();
    
    // Inner hot accretion photon rim
    var rimGrad = ctx.createRadialGradient(cx, cy, r * 0.9, cx, cy, r * 1.15);
    rimGrad.addColorStop(0, 'rgba(0,0,0,1)');
    rimGrad.addColorStop(0.2, 'rgba(255,255,255,0.95)'); 
    rimGrad.addColorStop(0.5, 'rgba(255,140,0,0.75)'); 
    rimGrad.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = rimGrad;
    ctx.beginPath();
    ctx.arc(cx, cy, r * 1.15, 0, Math.PI * 2);
    ctx.fill();
    
    ctx.restore();
  }

  // ── Cursor Repulsion ──────────────────────────────────────
  var REPEL_R  = 90;
  var REPEL_R2 = REPEL_R * REPEL_R;
  var REPEL_F  = 55;

  function applyRepulsion() {
    var mx = mouse.x, my = mouse.y;
    var centerX = W / 2;
    var centerY = H / 2;
    for (var i = 0; i < microstars.length; i++) {
      var s  = microstars[i];
      var sx = centerX + Math.cos(s.ang) * s.rad;
      var sy = centerY + Math.sin(s.ang) * s.rad;
      var dx = (sx + s.ox) - mx;
      var dy = (sy + s.oy) - my;
      var d2 = dx * dx + dy * dy;
      if (d2 < REPEL_R2 && d2 > 0) {
        var dist  = Math.sqrt(d2);
        var force = (1 - dist / REPEL_R) * REPEL_F;
        s.ox += (dx / dist) * force * 0.14;
        s.oy += (dy / dist) * force * 0.14;
      }
      s.ox *= 0.88;
      s.oy *= 0.88;
    }
  }

  // ── Main Draw ─────────────────────────────────────────────
  function draw(now) {
    // 60-second cycle:
    // 0s - 45s: Normal
    // 45s - 53s: Suction & Growing Black Hole
    // 53s - 55s: Engulfed & Singularity flash
    // 55s - 60s: Fade-in & Respawn
    var cycleTime = now % 60000;
    var suctionT = 0;
    var fadeOpacity = 1.0;
    var flashOpacity = 0;

    if (cycleTime < 45000) {
      suctionT = 0;
      fadeOpacity = 1.0;
    } else if (cycleTime >= 45000 && cycleTime < 53000) {
      suctionT = (cycleTime - 45000) / 8000;
      fadeOpacity = 1.0 - suctionT;
    } else if (cycleTime >= 53000 && cycleTime < 55000) {
      suctionT = 1.0;
      fadeOpacity = 0.0;
      // blazingly bright explosion flash
      flashOpacity = 1.0 - (cycleTime - 53000) / 2000;
    } else {
      // Respawn fade-in
      suctionT = 0;
      fadeOpacity = (cycleTime - 55000) / 5000;
    }

    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, W, H);

    var centerX = W / 2;
    var centerY = H / 2;

    // Draw the Central Black Hole
    drawBlackHole(suctionT);

    // Draw planets
    for (var pi = 0; pi < planets.length; pi++) {
      drawPlanet(planets[pi], suctionT, fadeOpacity);
    }

    // Cursor repulsion
    applyRepulsion();

    // Update and draw microstars (galaxy rotation)
    for (var i = 0; i < microstars.length; i++) {
      var ms = microstars[i];
      var currentSpeed = ms.rotSpeed * (1 + suctionT * 12);
      ms.ang += currentSpeed;
      
      var currentRad = ms.rad;
      if (suctionT > 0) {
        currentRad = ms.rad * (1 - Math.pow(suctionT, 1.5));
      } else {
        ms.rad -= ms.inSpeed;
        if (ms.rad < 30) {
          ms.rad = Math.max(W, H) * 0.85 + Math.random() * 50;
          ms.ang = Math.random() * Math.PI * 2;
        }
      }
      
      var starX = centerX + Math.cos(ms.ang) * currentRad;
      var starY = centerY + Math.sin(ms.ang) * currentRad;
      
      ms.phase += 0.015;
      var a = Math.max(0.05, Math.min(ms.base + Math.sin(ms.phase) * 0.22, 0.95)) * fadeOpacity;
      if (a <= 0) continue;
      
      ctx.fillStyle = 'rgba(' + ms.color + ',' + a + ')';
      ctx.beginPath();
      ctx.arc(starX + ms.ox, starY + ms.oy, ms.r, 0, Math.PI * 2);
      ctx.fill();
    }

    // Update and draw shape-stars (Keplerian orbits)
    for (var j = 0; j < shapestars.length; j++) {
      var s = shapestars[j];
      var currentSpeed = s.rotSpeed * (1 + suctionT * 12);
      s.ang += currentSpeed;
      
      var currentRad = s.rad;
      if (suctionT > 0) {
        currentRad = s.rad * (1 - Math.pow(suctionT, 1.5));
      }
      
      var sx = centerX + Math.cos(s.ang) * currentRad;
      var sy = centerY + Math.sin(s.ang) * currentRad;
      
      s.phase += 0.005;
      var sa = Math.max(0.08, Math.min(s.base + Math.sin(s.phase) * 0.3, 0.88)) * fadeOpacity;
      if (sa <= 0) continue;
      
      ctx.save();
      ctx.shadowColor = 'rgba(' + s.color + ',' + (sa * 0.8) + ')';
      ctx.shadowBlur  = 7;
      ctx.fillStyle   = 'rgba(' + s.color + ',' + sa + ')';
      ctx.beginPath();
      ctx.arc(sx, sy, s.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }

    // Meteors (only drawn during normal phase)
    if (suctionT === 0) {
      maybeLaunchMeteor(now);
      drawMeteors();
    }

    // Supernova Collapse Blinding Flash Overlay
    if (flashOpacity > 0) {
      ctx.save();
      var flashGrd = ctx.createRadialGradient(centerX, centerY, 0, centerX, centerY, Math.max(W, H));
      flashGrd.addColorStop(0, 'rgba(255, 255, 255, ' + flashOpacity + ')');
      flashGrd.addColorStop(0.3, 'rgba(236, 72, 153, ' + (flashOpacity * 0.6) + ')');
      flashGrd.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = flashGrd;
      ctx.fillRect(0, 0, W, H);
      ctx.restore();
    }
  }

  // ── Loop ──────────────────────────────────────────────────
  function frame(now) {
    draw(now);
    requestAnimationFrame(frame);
  }

  // ── Init ──────────────────────────────────────────────────
  resize();
  buildMicroStars();
  buildShapeStars();
  nextMeteor = performance.now() + 1500;
  requestAnimationFrame(frame);

  window.addEventListener('resize', function() {
    resize();
    buildMicroStars();
    buildShapeStars();
  }, { passive: true });

})();
