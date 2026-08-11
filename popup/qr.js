import { SECURITY_LIMITS } from "./limits.js";

export function assertQrFileAllowed(file) {
  if (!file || !Number.isSafeInteger(file.size) || file.size <= 0) {
    throw new Error("QR image file is empty or invalid.");
  }
  if (file.size > SECURITY_LIMITS.maxQrFileBytes) {
    throw new Error(`QR image exceeds the ${Math.floor(SECURITY_LIMITS.maxQrFileBytes / 1024 / 1024)} MB file limit.`);
  }
  if (typeof file.type !== "string" || !file.type.toLowerCase().startsWith("image/")) {
    throw new Error("QR import requires an image file.");
  }
}

export function assertQrDimensions(width, height) {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width <= 0 || height <= 0) {
    throw new Error("QR image dimensions are invalid.");
  }
  if (
    width > SECURITY_LIMITS.maxQrSide ||
    height > SECURITY_LIMITS.maxQrSide ||
    width * height > SECURITY_LIMITS.maxQrPixels
  ) {
    throw new Error(
      `QR image exceeds the ${SECURITY_LIMITS.maxQrSide}px side or ${SECURITY_LIMITS.maxQrPixels}-pixel limit.`
    );
  }
}

export function qrSupportStatus() {
  const cameraSupported = "BarcodeDetector" in globalThis;
  return {
    supported: cameraSupported,
    reason: cameraSupported ? "" : "Live camera scan is not available in this Firefox build."
  };
}

export class QrScanner {
  constructor({ onDetect, onError }) {
    this.onDetect = onDetect;
    this.onError = onError;
    this.detector = null;
    this.stream = null;
    this.video = null;
    this.rafId = 0;
    this.running = false;
  }

  async ensureDetector() {
    const support = qrSupportStatus();
    if (!support.supported) {
      throw new Error(support.reason);
    }

    if (!this.detector) {
      this.detector = new BarcodeDetector({ formats: ["qr_code"] });
    }

    return this.detector;
  }

  decodeBitmapWithJsQr(bitmap) {
    assertQrDimensions(bitmap.width, bitmap.height);
    const jsQR = globalThis.jsQR;
    if (typeof jsQR !== "function") {
      throw new Error("QR image decoder is unavailable.");
    }

    const canvas = document.createElement("canvas");
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;

    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) {
      throw new Error("Unable to read image data.");
    }

    ctx.drawImage(bitmap, 0, 0);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: "attemptBoth"
    });

    return decoded?.data?.trim() || "";
  }

  async start(videoEl) {
    await this.ensureDetector();

    this.video = videoEl;
    this.stream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: "environment",
        width: { ideal: 1280, max: SECURITY_LIMITS.maxQrSide },
        height: { ideal: 720, max: SECURITY_LIMITS.maxQrSide }
      },
      audio: false
    });

    try {
      this.video.srcObject = this.stream;
      await this.video.play();
      assertQrDimensions(this.video.videoWidth, this.video.videoHeight);
    } catch (error) {
      this.stop();
      throw error;
    }

    this.running = true;
    this.loop();
  }

  stop() {
    this.running = false;

    if (this.rafId) {
      cancelAnimationFrame(this.rafId);
      this.rafId = 0;
    }

    if (this.video) {
      this.video.pause();
      this.video.srcObject = null;
    }

    if (this.stream) {
      this.stream.getTracks().forEach((track) => track.stop());
      this.stream = null;
    }
  }

  async loop() {
    if (!this.running || !this.detector || !this.video) {
      return;
    }

    try {
      const codes = await this.detector.detect(this.video);
      if (codes?.length) {
        const payload = codes[0].rawValue?.trim();
        if (payload) {
          this.onDetect(payload);
          this.stop();
          return;
        }
      }
    } catch (error) {
      this.onError(error instanceof Error ? error.message : String(error));
      this.stop();
      return;
    }

    this.rafId = requestAnimationFrame(() => this.loop());
  }

  async scanImage(file) {
    assertQrFileAllowed(file);
    const bitmap = await createImageBitmap(file);
    try {
      assertQrDimensions(bitmap.width, bitmap.height);
      if ("BarcodeDetector" in globalThis) {
        await this.ensureDetector();
        const codes = await this.detector.detect(bitmap);
        if (codes?.length && codes[0].rawValue) {
          return codes[0].rawValue.trim();
        }
      }

      const fallbackPayload = this.decodeBitmapWithJsQr(bitmap);
      if (fallbackPayload) {
        return fallbackPayload;
      }
    } finally {
      bitmap.close();
    }

    throw new Error("No QR payload found in image.");
  }
}
