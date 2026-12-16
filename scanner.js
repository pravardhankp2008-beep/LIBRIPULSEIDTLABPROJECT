/**
 * LibriPulse — scanner.js
 * Real WebRTC getUserMedia Camera + BarcodeDetector / jsQR Scanner + Image Upload Decoder.
 */
(function (global) {
  'use strict';

  let activeStream = null;
  let rafId = null;
  let lastScanAt = 0;
  let detector = null;
  let torchEnabled = false;
  let mirrored = false;
  let soundEnabled = true;
  let scanCallback = null;
  let currentMode = 'lookup'; // 'lookup' | 'librarian-verify'
  let isScanning = false;
  let jsQrLoading = null;

  const SUPPORTED_FORMATS = [
    'qr_code', 'code_128', 'code_39', 'code_93',
    'ean_13', 'ean_8', 'upc_a', 'upc_e', 'itf', 'data_matrix'
  ];

  function el(id) {
    return document.getElementById(id);
  }

  async function ensureDecoderReady() {
    if ('BarcodeDetector' in global && !detector) {
      try {
        const available = await global.BarcodeDetector.getSupportedFormats();
        const formats = SUPPORTED_FORMATS.filter((f) => available.includes(f));
        detector = new global.BarcodeDetector({
          formats: formats.length ? formats : ['qr_code']
        });
      } catch (e) {
        try {
          detector = new global.BarcodeDetector();
        } catch (err) {
          detector = null;
        }
      }
    }

    // Load jsQR as fallback if BarcodeDetector is unavailable (e.g. Firefox)
    if (!detector && typeof global.jsQR !== 'function') {
      if (!jsQrLoading) {
        jsQrLoading = new Promise((resolve) => {
          const script = document.createElement('script');
          script.src = 'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js';
          script.async = true;
          script.onload = () => resolve(true);
          script.onerror = () => resolve(false);
          document.head.appendChild(script);
        });
      }
      await jsQrLoading;
    }
  }

  function playScanChime() {
    if (!soundEnabled) return;
    try {
      const AudioCtx = global.AudioContext || global.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const now = ctx.currentTime;

      const osc1 = ctx.createOscillator();
      const gain1 = ctx.createGain();
      osc1.type = 'sine';
      osc1.frequency.setValueAtTime(880, now);
      osc1.frequency.setValueAtTime(1318.5, now + 0.07);
      gain1.gain.setValueAtTime(0.08, now);
      gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.22);
      osc1.connect(gain1);
      gain1.connect(ctx.destination);
      osc1.start(now);
      osc1.stop(now + 0.23);

      setTimeout(() => {
        ctx.close().catch(() => {});
      }, 350);
    } catch (e) {}

    if (navigator.vibrate) {
      try { navigator.vibrate([40, 30, 60]); } catch (e) {}
    }
  }

  function setStatus(text, tone = 'info') {
    const label = el('viewfinder-status-text');
    const dot = el('camera-live-dot');
    if (label) {
      label.textContent = text;
      label.dataset.tone = tone;
    }
    if (dot) {
      dot.className = `camera-live-dot ${tone}`;
    }
  }

  function clearOverlay() {
    const overlay = el('camera-overlay-canvas');
    if (!overlay) return;
    const ctx = overlay.getContext('2d');
    ctx.clearRect(0, 0, overlay.width, overlay.height);
  }

  function drawDetectionBox(points, videoEl) {
    const overlay = el('camera-overlay-canvas');
    if (!overlay || !videoEl || !points || points.length < 2) return;
    const w = videoEl.videoWidth || 640;
    const h = videoEl.videoHeight || 480;
    if (overlay.width !== w || overlay.height !== h) {
      overlay.width = w;
      overlay.height = h;
    }
    const ctx = overlay.getContext('2d');
    ctx.clearRect(0, 0, w, h);

    ctx.save();
    ctx.strokeStyle = '#10b981';
    ctx.lineWidth = Math.max(3, Math.round(w / 140));
    ctx.fillStyle = 'rgba(16, 185, 129, 0.16)';
    ctx.beginPath();
    points.forEach((pt, idx) => {
      if (idx === 0) ctx.moveTo(pt.x, pt.y);
      else ctx.lineTo(pt.x, pt.y);
    });
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
    ctx.restore();
  }

  async function decodeSource(source, width, height) {
    // 1. Native BarcodeDetector
    if (detector) {
      try {
        const results = await detector.detect(source);
        if (results && results.length > 0) {
          const hit = results[0];
          return {
            rawValue: hit.rawValue,
            format: hit.format || 'barcode',
            cornerPoints: hit.cornerPoints || null
          };
        }
      } catch (e) {}
    }

    // 2. jsQR Fallback (for QR codes)
    if (typeof global.jsQR === 'function' && width > 0 && height > 0) {
      const offscreen = el('camera-offscreen-canvas') || document.createElement('canvas');
      offscreen.width = width;
      offscreen.height = height;
      const ctx = offscreen.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(source, 0, 0, width, height);
      const imgData = ctx.getImageData(0, 0, width, height);
      const code = global.jsQR(imgData.data, width, height, { inversionAttempts: 'dontInvert' });
      if (code && code.data) {
        const loc = code.location;
        const pts = loc ? [
          loc.topLeftCorner,
          loc.topRightCorner,
          loc.bottomRightCorner,
          loc.bottomLeftCorner
        ] : null;
        return {
          rawValue: code.data,
          format: 'qr_code',
          cornerPoints: pts
        };
      }
    }

    return null;
  }

  async function populateCameraDevices(activeDeviceId) {
    const select = el('camera-device-select');
    if (!select || !navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) return;
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      const cams = devices.filter((d) => d.kind === 'videoinput');
      select.innerHTML = '';
      if (cams.length <= 1) {
        select.classList.add('hidden');
        return;
      }
      select.classList.remove('hidden');
      cams.forEach((cam, idx) => {
        const opt = document.createElement('option');
        opt.value = cam.deviceId;
        opt.textContent = cam.label || `Camera ${idx + 1}`;
        if (activeDeviceId && cam.deviceId === activeDeviceId) opt.selected = true;
        select.appendChild(opt);
      });
    } catch (e) {}
  }

  function updateTorchControl(stream) {
    const btnTorch = el('btn-camera-torch');
    if (!btnTorch) return;
    const track = stream && stream.getVideoTracks()[0];
    const caps = track && typeof track.getCapabilities === 'function' ? track.getCapabilities() : {};
    if (caps && caps.torch) {
      btnTorch.classList.remove('hidden');
      btnTorch.classList.toggle('active', torchEnabled);
    } else {
      btnTorch.classList.add('hidden');
    }
  }

  async function startCameraStream(preferredDeviceId) {
    const videoEl = el('camera-video');
    const fallbackEl = el('camera-fallback-panel');
    const stageEl = el('camera-stage');
    if (!videoEl) return;

    stopCameraStreamOnly();
    clearOverlay();

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      showFallback('Camera API is unavailable in this browser context (requires HTTPS or localhost).');
      return;
    }

    setStatus('Requesting camera access…', 'info');
    if (fallbackEl) fallbackEl.classList.add('hidden');
    if (stageEl) stageEl.classList.remove('hidden');

    const constraints = {
      audio: false,
      video: preferredDeviceId
        ? { deviceId: { exact: preferredDeviceId }, width: { ideal: 1280 }, height: { ideal: 720 } }
        : { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }
    };

    try {
      const stream = await navigator.mediaDevices.getUserMedia(constraints);
      activeStream = stream;
      videoEl.srcObject = stream;
      await videoEl.play();

      const track = stream.getVideoTracks()[0];
      const settings = track && typeof track.getSettings === 'function' ? track.getSettings() : {};
      await populateCameraDevices(settings.deviceId);
      updateTorchControl(stream);

      await ensureDecoderReady();

      if (!detector && typeof global.jsQR !== 'function') {
        setStatus('Live camera active — use "Upload Image" or sample strip if decoder is offline.', 'warn');
      } else {
        setStatus(
          currentMode === 'librarian-verify'
            ? 'Live camera active — point at Student Hold QR code'
            : 'Live camera active — point at Book QR or Barcode',
          'live'
        );
      }

      isScanning = true;
      lastScanAt = 0;
      rafId = requestAnimationFrame(scanLoop);
    } catch (err) {
      let msg = 'Unable to access camera.';
      if (err && (err.name === 'NotAllowedError' || err.name === 'PermissionDeniedError')) {
        msg = 'Camera permission denied. Allow camera access in your browser or upload an image below.';
      } else if (err && (err.name === 'NotFoundError' || err.name === 'DevicesNotFoundError')) {
        msg = 'No physical camera detected on this device. Upload a QR/barcode image or test with a sample tag below.';
      } else if (err && err.name === 'NotReadableError') {
        msg = 'Camera is currently in use by another application.';
      }
      showFallback(msg);
    }
  }

  function showFallback(reason) {
    stopCameraStreamOnly();
    const fallbackEl = el('camera-fallback-panel');
    const stageEl = el('camera-stage');
    const reasonEl = el('camera-fallback-reason');
    if (stageEl) stageEl.classList.add('hidden');
    if (fallbackEl) fallbackEl.classList.remove('hidden');
    if (reasonEl) reasonEl.textContent = reason;
    setStatus('Camera unavailable — fallback options ready', 'warn');
    renderFallbackSamples();
  }

  function renderFallbackSamples() {
    const strip = el('camera-sample-strip');
    const block = strip ? strip.closest('.fallback-samples-block') : null;
    if (!strip) return;
    const books = (global.appData && global.appData.books) ? global.appData.books.slice(0, 4) : [];
    if (!books.length) {
      strip.innerHTML = '';
      if (block) block.classList.add('hidden');
      return;
    }
    if (block) block.classList.remove('hidden');

    strip.innerHTML = books.map((b) => {
      const qrUrl = global.LibriQR ? global.LibriQR.toDataURL(b.id, { size: 72, quiet: 2 }) : '';
      return `
        <button type="button" class="sample-scan-chip" data-sample-code="${b.id}" title="Run ${b.id} through decoder">
          ${qrUrl ? `<img src="${qrUrl}" alt="QR ${b.id}" width="44" height="44" />` : ''}
          <span>
            <strong>${b.id}</strong>
            <small>${b.title.length > 18 ? b.title.slice(0, 18) + '…' : b.title}</small>
          </span>
        </button>
      `;
    }).join('');

    strip.querySelectorAll('.sample-scan-chip').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const code = btn.getAttribute('data-sample-code');
        // Feed the rendered QR image through the real decoder if available, else emit value
        const img = btn.querySelector('img');
        if (img && (detector || typeof global.jsQR === 'function')) {
          const decoded = await decodeSource(img, img.naturalWidth || 72, img.naturalHeight || 72);
          if (decoded) {
            handleDecodedResult(decoded);
            return;
          }
        }
        handleDecodedResult({ rawValue: code, format: 'qr_code', cornerPoints: null });
      });
    });
  }

  async function scanLoop(timestamp) {
    if (!isScanning) return;
    const videoEl = el('camera-video');
    if (videoEl && videoEl.readyState >= 2 && timestamp - lastScanAt >= 130) {
      lastScanAt = timestamp;
      const result = await decodeSource(videoEl, videoEl.videoWidth, videoEl.videoHeight);
      if (result && result.rawValue) {
        if (result.cornerPoints) {
          drawDetectionBox(result.cornerPoints, videoEl);
        }
        handleDecodedResult(result);
        return;
      }
    }
    rafId = requestAnimationFrame(scanLoop);
  }

  function handleDecodedResult(result) {
    isScanning = false;
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    playScanChime();
    setStatus(`Decoded (${result.format || 'code'}): ${result.rawValue.slice(0, 36)}`, 'success');

    const cb = scanCallback;
    setTimeout(() => {
      closeScanner();
      if (typeof cb === 'function') cb(result.rawValue, result.format);
    }, 260);
  }

  function stopCameraStreamOnly() {
    isScanning = false;
    torchEnabled = false;
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    if (activeStream) {
      activeStream.getTracks().forEach((t) => {
        try { t.stop(); } catch (e) {}
      });
      activeStream = null;
    }
    const videoEl = el('camera-video');
    if (videoEl) {
      videoEl.srcObject = null;
    }
  }

  function closeScanner() {
    stopCameraStreamOnly();
    const modal = el('camera-viewfinder-modal');
    if (modal) modal.classList.add('hidden');
    scanCallback = null;
  }

  async function openScanner(options = {}) {
    const modal = el('camera-viewfinder-modal');
    if (!modal) return;

    currentMode = options.mode || 'lookup';
    scanCallback = options.onScan || null;

    const titleEl = el('camera-modal-title');
    if (titleEl) {
      titleEl.textContent = currentMode === 'librarian-verify'
        ? 'Librarian Desk — Scan Student QR'
        : 'Live Camera Barcode & QR Scanner';
    }

    modal.classList.remove('hidden');
    await startCameraStream();
  }

  async function handleImageFileUpload(file) {
    if (!file) return;
    setStatus('Analyzing uploaded image…', 'info');
    await ensureDecoderReady();

    const img = new Image();
    const objectUrl = URL.createObjectURL(file);
    img.onload = async () => {
      try {
        const result = await decodeSource(img, img.naturalWidth, img.naturalHeight);
        URL.revokeObjectURL(objectUrl);
        if (result && result.rawValue) {
          handleDecodedResult(result);
        } else {
          setStatus('No QR code or barcode detected in that image. Try a clearer crop.', 'error');
          if (typeof global.showToast === 'function') {
            global.showToast('error', 'No readable QR code or barcode found in image.');
          }
        }
      } catch (e) {
        URL.revokeObjectURL(objectUrl);
        setStatus('Failed to decode image.', 'error');
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      setStatus('Could not load image file.', 'error');
    };
    img.src = objectUrl;
  }

  function bindScannerControls() {
    const closeBtn = el('btn-camera-close');
    const cancelBtn = el('btn-camera-cancel');
    const retryBtn = el('btn-camera-retry');
    const deviceSelect = el('camera-device-select');
    const torchBtn = el('btn-camera-torch');
    const mirrorBtn = el('btn-camera-mirror');
    const soundBtn = el('btn-camera-sound');
    const fileInput = el('camera-image-upload');
    const fallbackFileInput = el('camera-fallback-upload');
    const overlay = el('camera-viewfinder-modal');

    if (closeBtn) closeBtn.addEventListener('click', closeScanner);
    if (cancelBtn) cancelBtn.addEventListener('click', closeScanner);
    if (retryBtn) retryBtn.addEventListener('click', () => startCameraStream());

    if (overlay) {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) closeScanner();
      });
    }

    if (deviceSelect) {
      deviceSelect.addEventListener('change', () => {
        startCameraStream(deviceSelect.value);
      });
    }

    if (torchBtn) {
      torchBtn.addEventListener('click', async () => {
        if (!activeStream) return;
        const track = activeStream.getVideoTracks()[0];
        if (!track || !track.applyConstraints) return;
        torchEnabled = !torchEnabled;
        try {
          await track.applyConstraints({ advanced: [{ torch: torchEnabled }] });
          torchBtn.classList.toggle('active', torchEnabled);
        } catch (e) {
          torchEnabled = false;
          torchBtn.classList.remove('active');
        }
      });
    }

    if (mirrorBtn) {
      mirrorBtn.addEventListener('click', () => {
        mirrored = !mirrored;
        const videoEl = el('camera-video');
        if (videoEl) videoEl.classList.toggle('mirrored', mirrored);
        mirrorBtn.classList.toggle('active', mirrored);
      });
    }

    if (soundBtn) {
      soundBtn.addEventListener('click', () => {
        soundEnabled = !soundEnabled;
        soundBtn.classList.toggle('active', soundEnabled);
        soundBtn.textContent = soundEnabled ? '🔊 Sound On' : '🔇 Muted';
      });
    }

    [fileInput, fallbackFileInput].forEach((inp) => {
      if (inp) {
        inp.addEventListener('change', (e) => {
          const f = e.target.files && e.target.files[0];
          if (f) handleImageFileUpload(f);
          inp.value = '';
        });
      }
    });
  }

  if (typeof document !== 'undefined') {
    document.addEventListener('DOMContentLoaded', bindScannerControls);
  }

  global.LibriScanner = {
    open: openScanner,
    close: closeScanner,
    isOpen: () => {
      const m = el('camera-viewfinder-modal');
      return !!(m && !m.classList.contains('hidden'));
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
