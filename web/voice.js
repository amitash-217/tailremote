// Two-way voice: raw 16 kHz mono PCM16 over the session data channel (no codec needed).
// Frame: [0xA1, 0x01, ...PCM16 little-endian]. The 2-byte header keeps samples 2-byte aligned.
export const VOICE_TAG = 0xa1;
const RATE = 16000;
const FRAME_SAMPLES = 512;
const MAX_BUFFERED = 64 * 1024;

export function voiceSupported() {
  return Boolean(navigator.mediaDevices?.getUserMedia && (window.AudioContext || window.webkitAudioContext));
}

export function createVoice() {
  let ctx = null;
  let stream = null;
  let source = null;
  let processor = null;
  let session = null;
  let nextPlay = 0;
  let muted = true;

  function ensureContext() {
    if (ctx) return ctx;
    const Ctor = window.AudioContext || window.webkitAudioContext;
    try { ctx = new Ctor({ sampleRate: RATE }); } catch { ctx = new Ctor(); }
    return ctx;
  }

  function sendFrame(float) {
    if (!session?.sendBinary) return;
    const buf = new ArrayBuffer(2 + float.length * 2);
    const view = new DataView(buf);
    view.setUint8(0, VOICE_TAG);
    view.setUint8(1, 1);
    for (let i = 0; i < float.length; i++) {
      const v = Math.max(-1, Math.min(1, float[i]));
      view.setInt16(2 + i * 2, v < 0 ? v * 0x8000 : v * 0x7fff, true);
    }
    session.sendBinary(buf, MAX_BUFFERED);
  }

  async function unmute(nextSession) {
    session = nextSession;
    const audioCtx = ensureContext();
    await audioCtx.resume();
    if (!stream) {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
      });
      source = audioCtx.createMediaStreamSource(stream);
      processor = audioCtx.createScriptProcessor(FRAME_SAMPLES, 1, 1);
      const silent = audioCtx.createGain();
      silent.gain.value = 0;
      processor.onaudioprocess = (event) => {
        if (muted) return;
        sendFrame(event.inputBuffer.getChannelData(0));
      };
      source.connect(processor);
      processor.connect(silent);
      silent.connect(audioCtx.destination);
    }
    muted = false;
    session.sendRaw?.('voice-on');
  }

  function mute() {
    muted = true;
    session?.sendRaw?.('voice-off');
  }

  // Host mic frame -> speakers.
  function play(data) {
    if (muted || !ctx || data.byteLength < 4) return;
    const samples = (data.byteLength - 2) >> 1;
    const view = new DataView(data);
    const audio = ctx.createBuffer(1, samples, RATE);
    const out = audio.getChannelData(0);
    for (let i = 0; i < samples; i++) out[i] = view.getInt16(2 + i * 2, true) / 0x8000;
    const node = ctx.createBufferSource();
    node.buffer = audio;
    node.connect(ctx.destination);
    const now = ctx.currentTime;
    if (nextPlay < now + 0.02 || nextPlay > now + 0.4) nextPlay = now + 0.08;
    node.start(nextPlay);
    nextPlay += audio.duration;
  }

  function release() {
    muted = true;
    processor?.disconnect();
    source?.disconnect();
    stream?.getTracks().forEach((track) => track.stop());
    processor = source = stream = null;
    session = null;
    nextPlay = 0;
  }

  return { unmute, mute, play, release, get muted() { return muted; } };
}
