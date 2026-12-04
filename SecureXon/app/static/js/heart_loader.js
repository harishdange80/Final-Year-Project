(function () {
  'use strict';

  // RequestAnimationFrame polyfill/alias
  const requestAnimationFrame =
    window.requestAnimationFrame ||
    window.webkitRequestAnimationFrame ||
    window.mozRequestAnimationFrame ||
    window.oRequestAnimationFrame ||
    window.msRequestAnimationFrame ||
    function (callback) {
      window.setTimeout(callback, 1000 / 60);
    };

  function initHeartLoader() {
    const canvas = document.getElementById('heart-loader-canvas');
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    const width = canvas.width = 160;
    const height = canvas.height = 160;
    const rand = Math.random;

    // Heart geometry calculations
    // Formula for heart coordinate
    const heartPosition = function (rad) {
      return [
        Math.pow(Math.sin(rad), 3),
        -(15 * Math.cos(rad) - 5 * Math.cos(2 * rad) - 2 * Math.cos(3 * rad) - Math.cos(4 * rad))
      ];
    };

    const scaleAndTranslate = function (pos, sx, sy, dx, dy) {
      return [dx + pos[0] * sx, dy + pos[1] * sy];
    };

    // Calculate original points
    const pointsOrigin = [];
    const dr = 0.1; // Density of particles
    
    // Draw 3 layers of hearts to make it look full and dimensional
    // Scaled coordinates to fit perfectly in 160x160 canvas
    for (let i = 0; i < Math.PI * 2; i += dr) {
      pointsOrigin.push(scaleAndTranslate(heartPosition(i), 62, 3.8, 0, 0));
    }
    for (let i = 0; i < Math.PI * 2; i += dr) {
      pointsOrigin.push(scaleAndTranslate(heartPosition(i), 44, 2.7, 0, 0));
    }
    for (let i = 0; i < Math.PI * 2; i += dr) {
      pointsOrigin.push(scaleAndTranslate(heartPosition(i), 26, 1.6, 0, 0));
    }

    const heartPointsCount = pointsOrigin.length;
    const targetPoints = [];

    // Pulse function updates particle target positions based on heart shape and scale
    const pulse = function (kx, ky) {
      for (let i = 0; i < pointsOrigin.length; i++) {
        targetPoints[i] = [];
        targetPoints[i][0] = kx * pointsOrigin[i][0] + width / 2;
        // Shift center up by 20px to center it vertically
        targetPoints[i][1] = ky * pointsOrigin[i][1] + height / 2 - 20;
      }
    };

    // Particles setup
    const traceCount = 20; // Length of the particle trails
    const particles = [];
    for (let i = 0; i < heartPointsCount; i++) {
      const x = rand() * width;
      const y = rand() * height;
      particles[i] = {
        vx: 0,
        vy: 0,
        speed: rand() * 2.5 + 2.0, // adjusted speed for smaller bounds
        q: ~~(rand() * heartPointsCount),
        D: 2 * (i % 2) - 1,
        force: 0.72 + 0.14 * rand(), // drag force / dampening
        trace: Array.from({ length: traceCount }, () => ({ x: x, y: y }))
      };
    }

    const config = {
      traceK: 0.4,
      timeDelta: 0.012
    };



    let time = 0;
    let hue = 0;
    let lastVisible = false;

    function loop() {
      requestAnimationFrame(loop);

      const overlay = document.getElementById("loadingOverlay");
      const isVisible = overlay && overlay.style.display !== "none";

      if (!isVisible) {
        lastVisible = false;
        return;
      }

      if (!lastVisible) {
        // Just shown: clear the canvas to start fresh and reset particle positions
        ctx.clearRect(0, 0, width, height);
        lastVisible = true;
      }

      // Update base hue slowly over time
      hue = (hue + 0.35) % 360;

      // Update pulse scaling
      const n = -Math.cos(time);
      pulse((1 + n) * 0.5, (1 + n) * 0.5);
      time += ((Math.sin(time)) < 0 ? 9 : (n > 0.8) ? 0.25 : 1) * config.timeDelta;

      // Draw trail overlay with transparency preservation
      ctx.globalCompositeOperation = 'destination-out';
      ctx.fillStyle = 'rgba(0, 0, 0, 0.15)';
      ctx.fillRect(0, 0, width, height);
      ctx.globalCompositeOperation = 'source-over';

      // Render & update particles
      for (let i = particles.length; i--;) {
        const u = particles[i];
        const q = targetPoints[u.q];
        const dx = u.trace[0].x - q[0];
        const dy = u.trace[0].y - q[1];
        const length = Math.sqrt(dx * dx + dy * dy);

        if (10 > length) {
          if (0.95 < rand()) {
            u.q = ~~(rand() * heartPointsCount);
          } else {
            if (0.99 < rand()) {
              u.D *= -1;
            }
            u.q += u.D;
            u.q %= heartPointsCount;
            if (0 > u.q) {
              u.q += heartPointsCount;
            }
          }
        }

        u.vx += -dx / length * u.speed;
        u.vy += -dy / length * u.speed;
        u.trace[0].x += u.vx;
        u.trace[0].y += u.vy;
        u.vx *= u.force;
        u.vy *= u.force;

        for (let k = 0; k < u.trace.length - 1;) {
          const T = u.trace[k];
          const N = u.trace[++k];
          N.x -= config.traceK * (N.x - T.x);
          N.y -= config.traceK * (N.y - T.y);
        }

        // Draw particle traces
        // Hue rotates smoothly, offset by index for a premium gradient effect
        const p_hue = (hue + (i * 0.22)) % 360;
        ctx.fillStyle = `hsla(${p_hue}, 95%, 65%, 0.45)`;
        
        for (let k = 0; k < u.trace.length; k++) {
          ctx.fillRect(u.trace[k].x, u.trace[k].y, 1.5, 1.5);
        }
      }
    }

    loop();
  }

  // Bind initialization to page load
  const state = document.readyState;
  if (state === 'complete' || state === 'loaded' || state === 'interactive') {
    initHeartLoader();
  } else {
    document.addEventListener('DOMContentLoaded', initHeartLoader, false);
  }
})();
