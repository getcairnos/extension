// Client-side multimodal media processing for Cairn Browser Assistant Sidepanel.
// Images are resized/compressed via <canvas>; videos are converted client-side into
// 4–6 evenly spaced JPEG keyframes so raw multi-megabyte video blobs never touch the router.

export const MAX_ATTACHMENTS = 4;
export const MAX_TOTAL_FRAMES = 6;
export const MAX_IMAGE_LONGEST_EDGE = 1280;
export const IMAGE_JPEG_QUALITY = 0.82;
export const MAX_IMAGE_BYTES = 500 * 1024;
export const TINY_PASSTHROUGH_BYTES = 80 * 1024;

export const MAX_VIDEO_FILE_BYTES = 50 * 1024 * 1024;
export const VIDEO_FRAME_MAX_EDGE = 960;
export const VIDEO_FRAME_JPEG_QUALITY = 0.78;
export const VIDEO_KEYFRAME_MIN = 4;
export const VIDEO_KEYFRAME_MAX = 6;

export const DEFAULT_ATTACHMENT_PROMPT = "请结合我上传的画面帮我分析并诊断问题。";

const VALID_IMAGE_DATA_URL_RE = /^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=\s]+$/i;

let _attSeq = 0;
function nextAttId() {
  _attSeq += 1;
  return `att-${Date.now()}-${_attSeq}`;
}

export function formatMediaDuration(seconds) {
  const sec = Number.isFinite(seconds) && seconds > 0 ? Math.round(seconds) : 0;
  const mins = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${mins}:${String(rem).padStart(2, "0")}`;
}

export function formatTimestampMMSS(seconds) {
  const sec = Number.isFinite(seconds) && seconds > 0 ? Math.round(seconds) : 0;
  const mins = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${String(mins).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

export function computeScaledDimensions(width, height, maxEdge) {
  const w = Math.max(1, Math.round(Number(width) || 1));
  const h = Math.max(1, Math.round(Number(height) || 1));
  const limit = Math.max(1, Math.round(Number(maxEdge) || Math.max(w, h)));
  const longest = Math.max(w, h);
  if (longest <= limit) return { width: w, height: h };
  const ratio = limit / longest;
  return {
    width: Math.max(1, Math.round(w * ratio)),
    height: Math.max(1, Math.round(h * ratio)),
  };
}

// Selects 4–6 evenly spaced keyframe timestamps (in seconds) across a video duration.
// Respects an optional frameBudget so total frames in one message never exceed MAX_TOTAL_FRAMES.
export function selectVideoKeyframeTimestamps(durationSec, desiredCount = 5, frameBudget = MAX_TOTAL_FRAMES) {
  const budget = Math.max(1, Math.min(MAX_TOTAL_FRAMES, Math.floor(Number(frameBudget) || MAX_TOTAL_FRAMES)));
  const target = Math.max(
    1,
    Math.min(budget, Math.max(VIDEO_KEYFRAME_MIN, Math.min(VIDEO_KEYFRAME_MAX, Math.round(Number(desiredCount) || 5)))),
  );
  const dur = Number.isFinite(durationSec) && durationSec > 0 ? durationSec : 0;
  if (dur <= 0.1 || target === 1) {
    return [0];
  }
  // Keep final sample slightly before EOF so browsers reliably decode a real frame.
  const end = Math.max(0, dur - Math.min(0.15, dur * 0.05));
  const step = end / (target - 1);
  const out = [];
  for (let i = 0; i < target; i++) {
    const t = i === target - 1 ? end : i * step;
    out.push(Number(t.toFixed(2)));
  }
  return out;
}

export function estimateDataUrlBytes(dataUrl) {
  const s = String(dataUrl || "");
  const comma = s.indexOf(",");
  if (comma < 0) return 0;
  const b64 = s.slice(comma + 1).replace(/\s+/g, "");
  if (!b64) return 0;
  let padding = 0;
  if (b64.endsWith("==")) padding = 2;
  else if (b64.endsWith("=")) padding = 1;
  return Math.max(0, Math.floor((b64.length * 3) / 4) - padding);
}

export function validateImageDataUrl(dataUrl) {
  return VALID_IMAGE_DATA_URL_RE.test(String(dataUrl || "").trim());
}

export function countAttachmentFrames(attachments) {
  if (!Array.isArray(attachments)) return 0;
  let total = 0;
  for (const att of attachments) {
    if (!att || typeof att !== "object") continue;
    if (att.kind === "image") total += 1;
    else if (att.kind === "video_frames" && Array.isArray(att.frames)) total += att.frames.length;
  }
  return total;
}

export function validateAttachmentList(attachments) {
  if (!Array.isArray(attachments) || attachments.length === 0) {
    return { ok: true, totalFrames: 0, error: "" };
  }
  if (attachments.length > MAX_ATTACHMENTS) {
    return { ok: false, totalFrames: 0, error: `单条消息最多添加 ${MAX_ATTACHMENTS} 个附件` };
  }
  let totalFrames = 0;
  for (let i = 0; i < attachments.length; i++) {
    const att = attachments[i];
    if (!att || typeof att !== "object") {
      return { ok: false, totalFrames, error: `第 ${i + 1} 个附件格式无效` };
    }
    if (att.kind === "image") {
      totalFrames += 1;
      if (totalFrames > MAX_TOTAL_FRAMES) {
        return { ok: false, totalFrames, error: `单次最多发送 ${MAX_TOTAL_FRAMES} 帧画面（含视频关键帧）` };
      }
      if (!validateImageDataUrl(att.data_url)) {
        return { ok: false, totalFrames, error: `第 ${i + 1} 个图片数据格式无效` };
      }
    } else if (att.kind === "video_frames") {
      if (!Array.isArray(att.frames) || att.frames.length === 0) {
        return { ok: false, totalFrames, error: `第 ${i + 1} 个视频未包含有效关键帧` };
      }
      for (let j = 0; j < att.frames.length; j++) {
        totalFrames += 1;
        if (totalFrames > MAX_TOTAL_FRAMES) {
          return { ok: false, totalFrames, error: `单次最多发送 ${MAX_TOTAL_FRAMES} 帧画面（含视频关键帧）` };
        }
        if (!validateImageDataUrl(att.frames[j] && att.frames[j].data_url)) {
          return { ok: false, totalFrames, error: `第 ${i + 1} 个视频的第 ${j + 1} 帧无效` };
        }
      }
    } else {
      return { ok: false, totalFrames, error: `不支持的附件类型：${String(att.kind || "")}` };
    }
  }
  return { ok: true, totalFrames, error: "" };
}

export function resolveChatPromptWithAttachments(rawText, attachments) {
  const trimmed = String(rawText || "").trim();
  if (trimmed) return trimmed;
  if (Array.isArray(attachments) && attachments.length > 0) {
    return DEFAULT_ATTACHMENT_PROMPT;
  }
  return "";
}

export function buildAttachmentsPayload(attachments) {
  if (!Array.isArray(attachments) || attachments.length === 0) return [];
  const out = [];
  for (const att of attachments) {
    if (!att || typeof att !== "object") continue;
    if (att.kind === "image") {
      out.push({
        kind: "image",
        name: String(att.name || "image.jpg"),
        mime: String(att.mime || "image/jpeg"),
        data_url: String(att.data_url || ""),
      });
    } else if (att.kind === "video_frames") {
      const frames = Array.isArray(att.frames)
        ? att.frames.map((f) => ({
            time_sec: Number.isFinite(f.time_sec) ? Number(f.time_sec) : 0,
            data_url: String(f.data_url || ""),
          }))
        : [];
      out.push({
        kind: "video_frames",
        name: String(att.name || "video.mp4"),
        mime: String(att.mime || "video/mp4"),
        duration_sec: Number.isFinite(att.duration_sec) ? Number(att.duration_sec) : 0,
        width: Number.isFinite(att.width) ? Math.round(att.width) : 0,
        height: Number.isFinite(att.height) ? Math.round(att.height) : 0,
        frame_count: frames.length,
        frames,
      });
    }
  }
  return out;
}

export function formatVideoBadge(att) {
  if (!att || att.kind !== "video_frames") return "";
  const dur = formatMediaDuration(att.duration_sec);
  const count = Array.isArray(att.frames) ? att.frames.length : Number(att.frame_count) || 0;
  return `${dur} · ${count}帧`;
}

export function summarizeAttachmentsForHistory(attachments) {
  if (!Array.isArray(attachments) || attachments.length === 0) return "";
  const parts = [];
  for (const att of attachments) {
    if (!att) continue;
    if (att.kind === "image") parts.push(`图片: ${att.name || "截图"}`);
    else if (att.kind === "video_frames") parts.push(`视频: ${att.name || "录屏"} (${formatVideoBadge(att)})`);
  }
  return parts.length ? `[已附 ${parts.join("、")}]` : "";
}

// ---------- Browser DOM media processors ----------

function readBlobAsDataUrl(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("读取图片文件失败"));
    reader.readAsDataURL(blob);
  });
}

function loadImageElement(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("无法解码图片，文件可能已损坏或格式不受支持"));
    img.src = src;
  });
}

function encodeCanvasUnderCap(canvas, { preferredMime = "image/jpeg", quality = IMAGE_JPEG_QUALITY, maxBytes = MAX_IMAGE_BYTES } = {}) {
  let mime = preferredMime === "image/png" || preferredMime === "image/webp" ? preferredMime : "image/jpeg";
  let dataUrl = canvas.toDataURL(mime, quality);
  if (estimateDataUrlBytes(dataUrl) <= maxBytes) {
    return { dataUrl, mime };
  }
  // Fall back to progressively lower JPEG quality.
  mime = "image/jpeg";
  for (const q of [Math.min(quality, 0.78), 0.68, 0.56, 0.45]) {
    dataUrl = canvas.toDataURL(mime, q);
    if (estimateDataUrlBytes(dataUrl) <= maxBytes) {
      return { dataUrl, mime };
    }
  }
  // If still oversized (extremely detailed image), scale down once more.
  const down = document.createElement("canvas");
  down.width = Math.max(1, Math.round(canvas.width * 0.75));
  down.height = Math.max(1, Math.round(canvas.height * 0.75));
  const ctx = down.getContext("2d");
  if (ctx) {
    ctx.drawImage(canvas, 0, 0, down.width, down.height);
    dataUrl = down.toDataURL(mime, 0.65);
  }
  return { dataUrl, mime };
}

export async function compressImageBlob(fileOrBlob, {
  name = "",
  maxEdge = MAX_IMAGE_LONGEST_EDGE,
  quality = IMAGE_JPEG_QUALITY,
  maxBytes = MAX_IMAGE_BYTES,
} = {}) {
  const safeName = String(name || (fileOrBlob && fileOrBlob.name) || "image.jpg");
  const rawType = String((fileOrBlob && fileOrBlob.type) || "").toLowerCase();
  if (rawType && !rawType.startsWith("image/")) {
    throw new Error(`文件“${safeName}”不是有效的图片格式`);
  }

  const objUrl = URL.createObjectURL(fileOrBlob);
  try {
    const img = await loadImageElement(objUrl);
    const natW = img.naturalWidth || img.width || 1;
    const natH = img.naturalHeight || img.height || 1;

    // Preserve tiny PNG/WebP/GIF directly without re-encoding when already small enough.
    if (
      (rawType === "image/png" || rawType === "image/webp" || rawType === "image/gif") &&
      fileOrBlob.size > 0 &&
      fileOrBlob.size <= TINY_PASSTHROUGH_BYTES &&
      Math.max(natW, natH) <= maxEdge
    ) {
      const directUrl = await readBlobAsDataUrl(fileOrBlob);
      if (validateImageDataUrl(directUrl) && estimateDataUrlBytes(directUrl) <= maxBytes) {
        return {
          id: nextAttId(),
          kind: "image",
          name: safeName,
          mime: rawType,
          data_url: directUrl,
          thumbUrl: directUrl,
          width: natW,
          height: natH,
          sizeBytes: estimateDataUrlBytes(directUrl),
        };
      }
    }

    const { width, height } = computeScaledDimensions(natW, natH, maxEdge);
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("浏览器画布初始化失败");
    ctx.drawImage(img, 0, 0, width, height);

    const { dataUrl, mime } = encodeCanvasUnderCap(canvas, {
      preferredMime: "image/jpeg",
      quality,
      maxBytes,
    });
    const finalBytes = estimateDataUrlBytes(dataUrl);
    if (!validateImageDataUrl(dataUrl) || finalBytes === 0) {
      throw new Error(`图片“${safeName}”处理失败`);
    }
    if (finalBytes > maxBytes) {
      throw new Error(`图片“${safeName}”压缩后仍超过 500 KB 限制，请裁剪后重试`);
    }
    return {
      id: nextAttId(),
      kind: "image",
      name: safeName,
      mime,
      data_url: dataUrl,
      thumbUrl: dataUrl,
      width,
      height,
      sizeBytes: finalBytes,
    };
  } finally {
    URL.revokeObjectURL(objUrl);
  }
}

export async function compressDataUrlImage(dataUrl, {
  name = "tab-screenshot.jpg",
  maxEdge = MAX_IMAGE_LONGEST_EDGE,
  quality = IMAGE_JPEG_QUALITY,
  maxBytes = MAX_IMAGE_BYTES,
} = {}) {
  const img = await loadImageElement(dataUrl);
  const natW = img.naturalWidth || img.width || 1;
  const natH = img.naturalHeight || img.height || 1;
  const { width, height } = computeScaledDimensions(natW, natH, maxEdge);
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("浏览器画布初始化失败");
  ctx.drawImage(img, 0, 0, width, height);

  const { dataUrl: outUrl, mime } = encodeCanvasUnderCap(canvas, {
    preferredMime: "image/jpeg",
    quality,
    maxBytes,
  });
  return {
    id: nextAttId(),
    kind: "image",
    name,
    mime,
    data_url: outUrl,
    thumbUrl: outUrl,
    width,
    height,
    sizeBytes: estimateDataUrlBytes(outUrl),
  };
}

function waitForVideoEvent(video, eventName, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("视频解析超时，请检查文件是否损坏或编码不受浏览器支持"));
    }, timeoutMs);
    const onOk = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve();
    };
    const onErr = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("无法解码该视频文件，请确认浏览器支持该视频格式（推荐 MP4/WebM）"));
    };
    const cleanup = () => {
      clearTimeout(timer);
      video.removeEventListener(eventName, onOk);
      video.removeEventListener("error", onErr);
    };
    video.addEventListener(eventName, onOk, { once: true });
    video.addEventListener("error", onErr, { once: true });
  });
}

export async function extractVideoKeyframes(file, {
  desiredFrames = 5,
  frameBudget = MAX_TOTAL_FRAMES,
  maxEdge = VIDEO_FRAME_MAX_EDGE,
  quality = VIDEO_FRAME_JPEG_QUALITY,
  onProgress = null,
} = {}) {
  const safeName = String((file && file.name) || "video.mp4");
  if (!file || typeof file.size !== "number") {
    throw new Error("无效的视频文件");
  }
  if (file.size > MAX_VIDEO_FILE_BYTES) {
    throw new Error(`视频“${safeName}”超过 50 MB 上限，请先裁剪后再上传`);
  }
  const budget = Math.max(0, Math.floor(Number(frameBudget) || 0));
  if (budget < 1) {
    throw new Error(`单次最多发送 ${MAX_TOTAL_FRAMES} 帧画面，请先移除部分附件后再添加视频`);
  }

  const objUrl = URL.createObjectURL(file);
  const video = document.createElement("video");
  video.muted = true;
  video.playsInline = true;
  video.preload = "auto";
  video.crossOrigin = "anonymous";

  try {
    const metaPromise = waitForVideoEvent(video, "loadedmetadata", 10000);
    video.src = objUrl;
    video.load();
    await metaPromise;

    const durationSec = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 0;
    const natW = video.videoWidth || 0;
    const natH = video.videoHeight || 0;
    if (!natW || !natH) {
      throw new Error(`视频“${safeName}”不包含可解码的视频画面`);
    }

    const timestamps = selectVideoKeyframeTimestamps(durationSec, desiredFrames, budget);
    const { width, height } = computeScaledDimensions(natW, natH, maxEdge);
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("浏览器画布初始化失败");

    const frames = [];
    for (let i = 0; i < timestamps.length; i++) {
      const t = timestamps[i];
      if (typeof onProgress === "function") {
        onProgress({ current: i + 1, total: timestamps.length, name: safeName });
      }
      const seekPromise = waitForVideoEvent(video, "seeked", 8000);
      video.currentTime = t;
      await seekPromise;
      ctx.drawImage(video, 0, 0, width, height);
      const { dataUrl } = encodeCanvasUnderCap(canvas, {
        preferredMime: "image/jpeg",
        quality,
        maxBytes: MAX_IMAGE_BYTES,
      });
      if (!validateImageDataUrl(dataUrl)) {
        throw new Error(`提取视频第 ${i + 1} 帧失败`);
      }
      frames.push({ time_sec: t, data_url: dataUrl });
    }

    return {
      id: nextAttId(),
      kind: "video_frames",
      name: safeName,
      mime: String(file.type || "video/mp4"),
      duration_sec: Number(durationSec.toFixed(2)),
      width,
      height,
      frame_count: frames.length,
      frames,
      thumbUrl: frames[0].data_url,
    };
  } finally {
    video.removeAttribute("src");
    try {
      video.load();
    } catch {
      /* ignore */
    }
    URL.revokeObjectURL(objUrl);
  }
}
