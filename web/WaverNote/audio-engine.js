/* ============================================================
   WaverNote · motor de audio real
   Reproduce los archivos subidos por el usuario con <audio>.
   El visualizador usa la salida real mediante Web Audio.
   ============================================================ */

class WaveEngine {
  constructor() {
    this.audio = new Audio();
    this.alt = new Audio();
    // "auto" y no "metadata": con metadata el archivo no se pedía hasta
    // apretar play, así que la canción tardaba en arrancar y se frenaba a
    // mitad de tema en cuanto la conexión flojeaba. Con "auto" el navegador
    // va bufferizando por adelantado.
    [this.audio, this.alt].forEach((element) => {
      element.preload = "auto";
      element.crossOrigin = "anonymous";
    });

    // Dos elementos permiten que la canción que entra se superponga con la
    // que sale. El visualizador escucha la mezcla de los dos.
    this.slots = [
      { el: this.audio, gain: 1 },
      { el: this.alt, gain: 1 }
    ];
    this.activeIndex = 0;
    this.masterVolume = 1;
    this.crossfadeToken = 0;
    this.crossfadeAvailable = true;
    this.gains = [];
    this.attachElement(this.audio, 0);
    this.attachElement(this.alt, 1);

    this.context = null;
    this.sources = [];
    this.analyser = null;
    // Salida final del grafo: permite entregar la mezcla en mono para los
    // teléfonos que con estéreo suenan apagados, con eco o distorsionados.
    this.output = null;
    this.outputMode = "stereo";
    this.levels = null;
    this.waveform = null;
    this.currentUrl = "";
    this.graphFailed = false;
    this.buffering = false;
    this.lastError = "";

    // Precarga de la siguiente canción: el archivo queda en la caché de medios
    // del navegador y cuando llega el turno arranca al toque.
    this.prefetchEl = null;
    this.prefetchUrl = "";

    this.onEnded = null;
    this.onMetadata = null;
    this.onError = null;
    this.onBuffering = null;
    // El sistema puede pausar o reanudar el <audio> por su cuenta (llamadas,
    // audífonos, foco de audio). Estos avisos mantienen la interfaz al día.
    this.onPause = null;
    this.onPlaying = null;
    // Evita confundir una pausa propia (cambio de pista, fundido) con una
    // pausa externa mientras el elemento se está preparando.
    this.suppressPauseUntil = 0;
  }

  attachElement(element, slot) {
    element.addEventListener("ended", () => {
      if (slot === this.activeIndex) this.onEnded?.();
    });
    element.addEventListener("loadedmetadata", () => {
      if (slot === this.activeIndex) this.onMetadata?.(element.duration || 0);
    });
    element.addEventListener("error", () => {
      if (slot === this.activeIndex) this.onError?.();
    });

    // Estados de red del elemento de audio: cuando se queda sin datos hay que
    // avisarlo, si no la app parece trabada en mitad de la canción.
    element.addEventListener("waiting", () => {
      if (slot === this.activeIndex) this.setBuffering(true);
    });
    element.addEventListener("stalled", () => {
      if (slot === this.activeIndex) this.setBuffering(true);
    });
    element.addEventListener("playing", () => {
      if (slot !== this.activeIndex) return;
      this.setBuffering(false);
      this.onPlaying?.();
    });
    element.addEventListener("pause", () => {
      if (slot !== this.activeIndex) return;
      if (element.ended) return;
      if (performance.now() < this.suppressPauseUntil) return;
      this.onPause?.();
    });
    element.addEventListener("canplaythrough", () => {
      if (slot === this.activeIndex) this.setBuffering(false);
    });
  }

  activeElement() {
    return this.slots[this.activeIndex].el;
  }

  applyElementVolumes() {
    const master = clamp(Number(this.masterVolume) || 0, 0, 1);
    this.slots.forEach((slot) => {
      slot.el.volume = master;
    });
  }

  // La ganancia del cruce se programa en el reloj de Web Audio, no con
  // requestAnimationFrame: en segundo plano el navegador frena los cuadros y
  // el fundido quedaría a mitad de camino.
  setSlotGain(index, value, immediate = true) {
    const node = this.gains[index];
    if (!node || !this.context) return;
    const now = this.context.currentTime;
    const gain = node.gain;
    if (typeof gain.cancelScheduledValues === "function") gain.cancelScheduledValues(now);
    if (immediate) {
      if (typeof gain.setValueAtTime === "function") gain.setValueAtTime(value, now);
      else gain.value = value;
    }
  }

  scheduleSlotGain(index, fromValue, toValue, seconds) {
    const node = this.gains[index];
    if (!node || !this.context) return;
    const now = this.context.currentTime;
    const gain = node.gain;
    if (typeof gain.cancelScheduledValues === "function") gain.cancelScheduledValues(now);
    if (typeof gain.setValueAtTime === "function") gain.setValueAtTime(fromValue, now);
    else gain.value = fromValue;
    if (typeof gain.linearRampToValueAtTime === "function") {
      gain.linearRampToValueAtTime(toValue, now + Math.max(0.05, seconds));
    } else {
      gain.value = toValue;
    }
  }

  setBuffering(value) {
    const next = Boolean(value);
    if (next === this.buffering) return;
    this.buffering = next;
    this.onBuffering?.(next);
  }

  isBuffering() {
    return this.buffering;
  }

  // Deja el archivo de la siguiente canción downloading en segundo plano.
  // Acepta una canción o una URL; si está descargada usa el blob local.
  async prefetch(track) {
    const target = await this.resolveSource(track);
    // Sin siguiente canción no queda nada que precargar: se suelta lo anterior
    // para no seguir bajando un archivo al pedo.
    if (!target || target === this.currentUrl) {
      this.clearPrefetch();
      return;
    }
    if (this.prefetchUrl === target) return;

    this.clearPrefetch();
    try {
      const el = new Audio();
      el.preload = "auto";
      el.crossOrigin = "anonymous";
      el.src = target;
      if (typeof el.load === "function") el.load();
      this.prefetchEl = el;
      this.prefetchUrl = target;
    } catch (err) {
      this.prefetchEl = null;
      this.prefetchUrl = "";
    }
  }

  // Fuente de reproducción: primero las descargas locales y, si no hay,
  // el archivo remoto. Sin conexión y sin descarga devuelve "".
  async resolveSource(track) {
    if (track && typeof track === "object") {
      const cached =
        typeof waOffline !== "undefined" ? await waOffline.playbackURL(track) : "";
      if (cached) return cached;
      if (navigator.onLine === false) return "";
      return String(track.audioUrl || "");
    }
    return String(track || "");
  }

  clearPrefetch() {
    const el = this.prefetchEl;
    this.prefetchEl = null;
    this.prefetchUrl = "";
    if (!el) return;
    try {
      el.pause();
      el.removeAttribute("src");
      if (typeof el.load === "function") el.load();
    } catch (err) {
      /* noop */
    }
  }

  ensureGraph() {
    if (this.context || this.graphFailed) return Boolean(this.context);

    try {
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;
      if (!AudioContextClass) {
        this.graphFailed = true;
        return false;
      }

      this.context = new AudioContextClass();
      this.analyser = this.context.createAnalyser();
      // 1024 muestras dan 512 bandas: suficiente para separar graves, medios
      // y agudos sin que el visualizador se vea repetitivo.
      this.analyser.fftSize = 1024;
      this.analyser.smoothingTimeConstant = 0.72;
      this.levels = new Uint8Array(this.analyser.frequencyBinCount);
      this.waveform = new Uint8Array(this.analyser.fftSize);

      this.sources = [];
      this.gains = [];
      this.slots.forEach((slot, index) => {
        try {
          const source = this.context.createMediaElementSource(slot.el);
          const gain = this.context.createGain();
          gain.gain.value = 1;
          source.connect(gain);
          gain.connect(this.analyser);
          this.sources[index] = source;
          this.gains[index] = gain;
        } catch (err) {
          // Si el navegador no deja crear la segunda fuente, el fundido
          // sigue funcionando sin superposición.
          this.sources[index] = null;
          this.gains[index] = null;
          if (index > 0) this.crossfadeAvailable = false;
        }
      });

      this.output = this.context.createGain();
      this.output.gain.value = 1;
      this.applyOutputMode();
      this.analyser.connect(this.output);
      this.output.connect(this.context.destination);
      return true;
    } catch (err) {
      this.graphFailed = true;
      this.context = null;
      this.analyser = null;
      return false;
    }
  }

  // "stereo" deja pasar los dos canales tal cual; "mono" los mezcla en uno
  // solo antes de la salida. En los altavoces de un teléfono el canal único
  // suena igual en todos y evita el eco o el sonido "atrapado" que algunos
  // dispositivos producen al procesar el estéreo.
  setOutputMode(mode) {
    this.outputMode = mode === "mono" ? "mono" : "stereo";
    this.applyOutputMode();
  }

  applyOutputMode() {
    const out = this.output;
    if (!out) return;
    try {
      if (this.outputMode === "mono") {
        out.channelCount = 1;
        out.channelCountMode = "explicit";
        out.channelInterpretation = "speakers";
      } else {
        out.channelCountMode = "max";
        out.channelCount = 2;
        out.channelInterpretation = "speakers";
      }
    } catch (err) {
      /* el navegador mantiene la salida por defecto */
    }
  }

  async start(track, offset = 0, options = {}) {
    if (!track) return false;

    const source = await this.resolveSource(track);
    if (!source) {
      this.lastError = "offline";
      return false;
    }
    this.lastError = "";

    this.ensureGraph();

    const crossfadeSeconds = Math.max(0, Number(options.crossfade) || 0);
    const crossfade =
      crossfadeSeconds > 0 &&
      this.crossfadeAvailable &&
      this.sources.length > 1 &&
      Boolean(this.sources[0]) &&
      Boolean(this.sources[1]) &&
      !this.activeElement().paused &&
      Number(this.activeElement().readyState) > 0;

    const targetIndex = crossfade ? 1 - this.activeIndex : this.activeIndex;
    const target = this.slots[targetIndex].el;
    const sameSource =
      target.src === source ||
      (target.currentSrc && target.currentSrc === source);

    if (!sameSource) {
      // Cambiar la fuente puede disparar un "pause" del elemento anterior:
      // se marca como propio para no avisarle al reproductor.
      this.suppressPauseUntil = performance.now() + 500;
      // Si esta canción ya estaba precargada para el siguiente turno, se suelta
      // el elemento de precarga: si no, el archivo se descargaría dos veces.
      if (this.prefetchUrl === source) this.clearPrefetch();
      target.src = source;
      try {
        target.load();
      } catch (err) {
        /* algunos navegadores cargan solos */
      }
    }
    this.currentUrl = source;

    if (crossfade) {
      // La pista que entra arranca en silencio; el cruce se programa recién
      // cuando el navegador confirma que puede reproducir.
      this.slots[this.activeIndex].gain = 1;
      this.slots[targetIndex].gain = 0;
      this.setSlotGain(this.activeIndex, 1);
      this.setSlotGain(targetIndex, 0);
      this.applyElementVolumes();
      try {
        target.currentTime = 0;
      } catch (err) {
        /* el navegador ajustará al rango válido */
      }
    } else {
      this.cancelCrossfade();
      this.slots.forEach((slot) => {
        slot.gain = 1;
      });
      this.applyElementVolumes();
    }

    // Si el archivo todavía no está listo la app queda en "cargando" hasta que
    // empieza a sonar: así se ve que la canción se está preparando y no que
    // la app se quedó trabada.
    if (Number(target.readyState) < 3) {
      this.setBuffering(true);
    }

    if (this.context?.state === "suspended") {
      try {
        await this.context.resume();
      } catch (err) {
        /* el audio del elemento sigue funcionando */
      }
    }

    const safeOffset = Number(offset);
    if (!crossfade && Number.isFinite(safeOffset) && safeOffset > 0.05) {
      try {
        target.currentTime = safeOffset;
      } catch (err) {
        /* el navegador ajustará al rango válido */
      }
    }

    if (crossfade) this.activeIndex = targetIndex;

    try {
      await target.play();
    } catch (err) {
      this.lastError = err?.name || "playback";
      if (crossfade) {
        this.activeIndex = targetIndex === 0 ? 1 : 0;
        this.slots[targetIndex].gain = 1;
        this.slots[this.activeIndex].gain = 1;
        this.setSlotGain(0, 1);
        this.setSlotGain(1, 1);
        this.applyElementVolumes();
      }
      return false;
    }

    if (crossfade) {
      this.beginCrossfade(targetIndex === 0 ? 1 : 0, targetIndex, crossfadeSeconds);
    } else {
      this.applyElementVolumes();
    }
    return true;
  }

  // Cruce suave entre la pista que sale y la que entra. La ganancia de cada
  // elemento se mueve por separado para que el volumen general del reproductor
  // siga mandando sobre la mezcla.
  beginCrossfade(fromIndex, toIndex, seconds) {
    const token = ++this.crossfadeToken;
    const from = this.slots[fromIndex];
    const to = this.slots[toIndex];
    const duration = Math.max(0.16, Number(seconds) || 0);

    from.gain = 1;
    to.gain = 0;
    this.scheduleSlotGain(fromIndex, 1, 0, duration);
    this.scheduleSlotGain(toIndex, 0, 1, duration);

    // La limpieza puede llegar tarde si el sistema frena los temporizadores en
    // segundo plano; el audio ya quedó bien programado en el reloj de Web Audio.
    window.setTimeout(() => {
      if (token !== this.crossfadeToken) return;
      try {
        from.el.pause();
        from.el.currentTime = 0;
      } catch (err) {
        /* noop */
      }
      from.gain = 1;
      to.gain = 1;
      this.setSlotGain(fromIndex, 1);
      this.setSlotGain(toIndex, 1);
    }, duration * 1000 + 60);
  }

  cancelCrossfade() {
    this.crossfadeToken += 1;
    const inactive = this.slots[1 - this.activeIndex];
    try {
      inactive.el.pause();
    } catch (err) {
      /* noop */
    }
    this.slots.forEach((slot) => {
      slot.gain = 1;
    });
    this.setSlotGain(0, 1);
    this.setSlotGain(1, 1);
    this.applyElementVolumes();
  }

  pause() {
    this.suppressPauseUntil = performance.now() + 500;
    this.slots.forEach((slot) => {
      try {
        slot.el.pause();
      } catch (err) {
        /* noop */
      }
    });
    this.setBuffering(false);
  }

  stop() {
    this.suppressPauseUntil = performance.now() + 500;
    this.cancelCrossfade();
    this.slots.forEach((slot) => {
      try {
        slot.el.pause();
        slot.el.currentTime = 0;
      } catch (err) {
        /* noop */
      }
    });
    this.setBuffering(false);
  }

  seek(seconds) {
    try {
      this.activeElement().currentTime = Math.max(0, Number(seconds) || 0);
    } catch (err) {
      /* noop */
    }
  }

  getTime() {
    return Number(this.activeElement().currentTime) || 0;
  }

  isPaused() {
    return Boolean(this.activeElement().paused);
  }

  hasEnded() {
    return Boolean(this.activeElement().ended);
  }

  getDuration() {
    return Number(this.activeElement().duration) || 0;
  }

  setVolume(value) {
    this.masterVolume = clamp(Number(value) || 0, 0, 1);
    this.applyElementVolumes();
  }

  setMuted(muted) {
    this.slots.forEach((slot) => {
      slot.el.muted = Boolean(muted);
    });
  }

  getLevels() {
    if (!this.analyser || !this.levels) return null;
    this.analyser.getByteFrequencyData(this.levels);
    return this.levels;
  }

  // Espectro + volumen real (RMS) de la onda que está sonando. El RMS es el
  // que manda en la altura general del visualizador: los graves fuertes de un
  // tema no inflan las barras si el volumen real es bajo.
  getSpectrum() {
    if (!this.analyser || !this.levels) return null;

    this.analyser.getByteFrequencyData(this.levels);

    if (!this.waveform || this.waveform.length !== this.analyser.fftSize) {
      this.waveform = new Uint8Array(this.analyser.fftSize);
    }
    this.analyser.getByteTimeDomainData(this.waveform);

    let squares = 0;
    let peak = 0;
    for (let i = 0; i < this.waveform.length; i += 1) {
      const sample = (this.waveform[i] - 128) / 128;
      squares += sample * sample;
      const abs = Math.abs(sample);
      if (abs > peak) peak = abs;
    }

    return {
      frequency: this.levels,
      bins: this.analyser.frequencyBinCount,
      rms: Math.sqrt(squares / this.waveform.length),
      peak,
      sampleRate: Number(this.context?.sampleRate) || 44100
    };
  }
}
