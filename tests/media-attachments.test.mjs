import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import {
  buildAttachmentsPayload,
  computeScaledDimensions,
  countAttachmentFrames,
  DEFAULT_ATTACHMENT_PROMPT,
  estimateDataUrlBytes,
  formatMediaDuration,
  formatVideoBadge,
  MAX_ATTACHMENTS,
  MAX_TOTAL_FRAMES,
  resolveChatPromptWithAttachments,
  selectVideoKeyframeTimestamps,
  summarizeAttachmentsForHistory,
  validateAttachmentList,
  validateImageDataUrl,
} from "../src/lib/media-attachments.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TINY_JPEG = "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/";
const TINY_PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB";

test("selectVideoKeyframeTimestamps picks evenly spaced timestamps within 4-6 frames and respects frame budget", () => {
  const ts5 = selectVideoKeyframeTimestamps(20, 5, 6);
  assert.equal(ts5.length, 5);
  assert.equal(ts5[0], 0);
  assert.ok(ts5[4] < 20 && ts5[4] >= 19.5, `final frame should be near end, got ${ts5[4]}`);
  for (let i = 1; i < ts5.length; i++) {
    assert.ok(ts5[i] > ts5[i - 1], "timestamps must be strictly increasing");
  }

  // Desired count clamped to [4..6] when budget allows.
  assert.equal(selectVideoKeyframeTimestamps(30, 2, 6).length, 4);
  assert.equal(selectVideoKeyframeTimestamps(30, 10, 6).length, 6);

  // Respects tighter remaining frame budget (e.g. 2 images already attached -> budget 4, or 4 images -> budget 2).
  assert.equal(selectVideoKeyframeTimestamps(30, 5, 2).length, 2);

  // Zero/unknown duration falls back to single frame at 0s.
  assert.deepEqual(selectVideoKeyframeTimestamps(0, 5, 6), [0]);
});

test("validateAttachmentList enforces attachment count, total frame cap, and strict image data URLs", () => {
  assert.equal(validateImageDataUrl(TINY_JPEG), true);
  assert.equal(validateImageDataUrl(TINY_PNG), true);
  assert.equal(validateImageDataUrl("data:image/svg+xml;base64,PHN2Zz4="), false);
  assert.equal(validateImageDataUrl("https://example.com/a.jpg"), false);
  assert.equal(validateImageDataUrl(""), false);

  // Valid mix: 1 image + 1 video with 4 frames = 5 total frames <= 6.
  const okMix = [
    { id: "1", kind: "image", name: "a.jpg", mime: "image/jpeg", data_url: TINY_JPEG },
    {
      id: "2",
      kind: "video_frames",
      name: "clip.mp4",
      duration_sec: 12,
      frames: [
        { time_sec: 0, data_url: TINY_JPEG },
        { time_sec: 4, data_url: TINY_JPEG },
        { time_sec: 8, data_url: TINY_JPEG },
        { time_sec: 11.8, data_url: TINY_JPEG },
      ],
    },
  ];
  const resOk = validateAttachmentList(okMix);
  assert.equal(resOk.ok, true);
  assert.equal(resOk.totalFrames, 5);
  assert.equal(countAttachmentFrames(okMix), 5);

  // Exceeding MAX_ATTACHMENTS (4) fails.
  const fiveImgs = Array.from({ length: MAX_ATTACHMENTS + 1 }, (_, i) => ({
    kind: "image",
    name: `img-${i}.jpg`,
    data_url: TINY_JPEG,
  }));
  assert.equal(validateAttachmentList(fiveImgs).ok, false);

  // Exceeding MAX_TOTAL_FRAMES (6) across images + video frames fails.
  const tooManyFrames = [
    { kind: "image", data_url: TINY_JPEG },
    { kind: "image", data_url: TINY_JPEG },
    {
      kind: "video_frames",
      name: "long.mp4",
      frames: Array.from({ length: 5 }, (_, i) => ({ time_sec: i * 2, data_url: TINY_JPEG })),
    },
  ];
  assert.equal(countAttachmentFrames(tooManyFrames), 7);
  assert.equal(validateAttachmentList(tooManyFrames).ok, false);

  // Invalid data_url or empty video frames fails.
  assert.equal(
    validateAttachmentList([{ kind: "image", data_url: "data:text/plain;base64,aGVsbG8=" }]).ok,
    false,
  );
  assert.equal(validateAttachmentList([{ kind: "video_frames", frames: [] }]).ok, false);
  assert.equal(validateAttachmentList([{ kind: "pdf", data_url: TINY_JPEG }]).ok, false);
});

test("buildAttachmentsPayload strips UI-only fields and formats image & video_frames cleanly", () => {
  const payload = buildAttachmentsPayload([
    {
      id: "att-1",
      kind: "image",
      name: "err.png",
      mime: "image/png",
      data_url: TINY_PNG,
      thumbUrl: TINY_PNG,
      sizeBytes: 32,
    },
    {
      id: "att-2",
      kind: "video_frames",
      name: "repro.mp4",
      mime: "video/mp4",
      duration_sec: 12.3,
      width: 960,
      height: 540,
      thumbUrl: TINY_JPEG,
      frames: [
        { time_sec: 0, data_url: TINY_JPEG },
        { time_sec: 6, data_url: TINY_JPEG },
      ],
    },
  ]);

  assert.equal(payload.length, 2);
  assert.deepEqual(payload[0], {
    kind: "image",
    name: "err.png",
    mime: "image/png",
    data_url: TINY_PNG,
  });
  assert.deepEqual(payload[1], {
    kind: "video_frames",
    name: "repro.mp4",
    mime: "video/mp4",
    duration_sec: 12.3,
    width: 960,
    height: 540,
    frame_count: 2,
    frames: [
      { time_sec: 0, data_url: TINY_JPEG },
      { time_sec: 6, data_url: TINY_JPEG },
    ],
  });
});

test("resolveChatPromptWithAttachments supplies default prompt when text is empty and attachments exist", () => {
  assert.equal(resolveChatPromptWithAttachments("", []), "");
  assert.equal(resolveChatPromptWithAttachments("   ", []), "");
  assert.equal(
    resolveChatPromptWithAttachments("   ", [{ kind: "image", data_url: TINY_JPEG }]),
    DEFAULT_ATTACHMENT_PROMPT,
  );
  assert.equal(
    resolveChatPromptWithAttachments("为什么报 403？", [{ kind: "image", data_url: TINY_JPEG }]),
    "为什么报 403？",
  );
});

test("dimension scaling, duration/video badge formatting, byte estimation and history summary", () => {
  assert.deepEqual(computeScaledDimensions(2560, 1440, 1280), { width: 1280, height: 720 });
  assert.deepEqual(computeScaledDimensions(640, 480, 1280), { width: 640, height: 480 });
  assert.equal(formatMediaDuration(12), "0:12");
  assert.equal(formatMediaDuration(65), "1:05");
  assert.equal(
    formatVideoBadge({ kind: "video_frames", duration_sec: 12, frames: [{}, {}, {}, {}] }),
    "0:12 · 4帧",
  );
  assert.ok(estimateDataUrlBytes("data:image/jpeg;base64,QUJD") === 3);
  assert.equal(
    summarizeAttachmentsForHistory([
      { kind: "image", name: "shot.jpg" },
      { kind: "video_frames", name: "demo.mp4", duration_sec: 12, frames: [{}, {}, {}, {}] },
    ]),
    "[已附 图片: shot.jpg、视频: demo.mp4 (0:12 · 4帧)]",
  );
});

test("sidepanel HTML ships multimodal upload, tab screenshot controls and preview strip", () => {
  const html = readFileSync(join(ROOT, "src", "sidepanel", "sidepanel.html"), "utf8");
  assert.match(html, /id="uploadMediaBtn"/);
  assert.match(html, /id="captureTabBtn"/);
  assert.match(html, /id="mediaFileInput"[^>]*accept="image\/\*,\s*video\/\*"/);
  assert.match(html, /id="attachmentStrip"/);
  assert.match(html, /id="attachmentProgress"/);
});
