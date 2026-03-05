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
        facingMode: "environment"
      },
      audio: false
    });

    this.video.srcObject = this.stream;
    await this.video.play();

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
    const bitmap = await createImageBitmap(file);
    try {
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
