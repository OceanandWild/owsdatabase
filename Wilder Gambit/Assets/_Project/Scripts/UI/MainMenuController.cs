using System.Collections;
using System.Collections.Generic;
using UnityEngine;
using UnityEngine.UIElements;
using WilderGambit.AI;
using WilderGambit.Core;
using WilderGambit.Services;

namespace WilderGambit.UI
{
    /// <summary>
    /// Controlador principal de la UI del Menú y Selector de Dificultad implementado con UI Toolkit (UXML/USS).
    /// Requiere: UIDocument con PanelSettings y VisualTreeAsset asignados.
    /// Usa el menú Editor: Wilder Gambit > Setup Main Menu para configurar automáticamente.
    /// </summary>
    [RequireComponent(typeof(UIDocument))]
    public class MainMenuController : MonoBehaviour
    {
        public static MainMenuController Instance { get; private set; }

        [Header("UI Toolkit Assets (asignar en Inspector o usar Wilder Gambit > Setup Main Menu)")]
        [SerializeField] public VisualTreeAsset mainMenuViewAsset;
        [SerializeField] public PanelSettings panelSettings;

        private UIDocument _uiDocument;
        private VisualElement _root;

        private VisualElement _mainMenuView;
        private VisualElement _difficultyView;
        private VisualElement _settingsModalView;
        private VisualElement _shopModalView;
        private VisualElement _yourPiecesModalView;
        private VisualElement _progressModalView;
        private VisualElement _progressClosedView;
        private VisualElement _inventoryModalView;

        private Button _btnPlay;
        private Button _btnYourPieces;
        private Button _btnInventory;
        private Label  _btnInventoryCount;
        private VisualElement _inventoryRail;
        private Button _btnSettings;
        private Button _btnShop;
        private Button _btnProgress;
        private Button _btnQuit;
        private Button _btnBackToMain;
        private Button _btnToggleCinematics;
        private Button _btnToggleMusic;
        private Button _btnToggleFullscreen;
        private Label  _lblToggleCinematics;
        private Label  _lblToggleMusic;
        private Label  _lblToggleFullscreen;
        private Button _btnCloseSettings;
        private Button _btnCloseShop;

        // ── Progreso y economía de Gambits ──
        private ProgressModal _progressModal;
        private ProgressClosedView _progressClosed;
        private GambitToast   _gambitToast;
        private Label         _menuGambitsValue;
        private Label         _btnProgressBadge;
        private bool          _progressEventsHooked;

        private Button _btnMenuMusicPrev;
        private Button _btnMenuMusicNext;
        private Button _btnMenuMusicOpen;
        private Button _btnBattleMusicPrev;
        private Button _btnBattleMusicNext;
        private Button _btnBattleMusicOpen;

        // Popup de Búsqueda de Música
        private VisualElement _musicSearchPopup;
        private Label         _lblMusicSearchTitle;
        private Label         _lblMusicSearchSubtitle;
        private TextField     _inputMusicSearch;
        private ScrollView    _scrollMusicTracks;
        private Button        _btnCloseMusicSearch;
        private bool          _isSearchingMenuMusic = true;

        private bool _isCinematicsEnabled = true;
        private bool _uiInitialized = false;

        private ShopModal _shopModal;
        private YourPiecesModal _yourPiecesModal;
        private InventoryModal _inventoryModal;
        private SeasonPassModal _seasonPassModal;
        private VisualElement _seasonPassModalView;
        private DulcesConversionModal _dulcesConversionModal;
        private GameUpdateModal _updateModal;

        // El Solsticio de Escarcha: tarjeta del rail + calendario de 24 puertas
        private SolsticeEventModal _solsticeModal;
        private VisualElement _solsticeModalView;
        private HolidayModal _holidayModal;
        private VisualElement _holidayModalView;
        private HolidayGiftsModal _holidayGiftsModal;
        private VisualElement _holidayGiftsModalView;
        // Track de Regalos: 6 contenedores y las misiones del evento
        private HolidayGiftTrackModal _holidayGiftTrackModal;
        private VisualElement _holidayGiftTrackModalView;
        private AnnouncementsModal _announcementsModal;
        private VisualElement _announcementsModalView;
        private Button _announcementsEntry;
        private VisualElement _solsticeEntry;
        private Label _solsticeEntryState;
        private Label _solsticeEntryBadge;
        private bool _solsticeEventsHooked;

        // Phase 8.2 — Dynamic Difficulty Suggestion
        private VisualElement _suggestionBanner;
        private Label _suggestionTitle;
        private Label _suggestionSubtitle;
        private Label _suggestionStreak;
        private Label _suggestionIcon;
        private Button _btnSuggestionAccept;
        private Button _btnSuggestionDismiss;
        private DifficultyLevel _pendingSuggestedLevel;

        // Premium vault — single CTA selection
        private DifficultyLevel? _selectedDifficulty;
        private DifficultyCarousel _modeCarousel;
        private Core.TimeControl _selectedTimeControl = Core.TimeControl.None;

        // Animaciones del menú: entrada escalonada, transiciones de vista y ambiente
        private readonly List<VisualElement> _mainStaggerItems = new List<VisualElement>();
        private readonly List<VisualElement> _diffStaggerItems = new List<VisualElement>();
        private int _staggerGeneration;
        private Coroutine _viewTransition;
        private Coroutine _headerIdle;
        private Coroutine _shineLoop;
        private float _headerIdleTime;
        private VisualElement _titleCrown;
        private VisualElement _separatorDiamond;
        private VisualElement _titleGlow;
        private Vector2 _parallaxMouseTarget;
        private Vector2 _parallaxMouseCurrent;
        private readonly Dictionary<VisualElement, IVisualElementScheduledItem> _modalHideSchedules =
            new Dictionary<VisualElement, IVisualElementScheduledItem>();

        private void Awake()
        {
            if (Instance != null && Instance != this)
            {
                Destroy(gameObject);
                return;
            }
            Instance = this;

            _uiDocument = GetComponent<UIDocument>();
            if (_uiDocument == null)
                _uiDocument = gameObject.AddComponent<UIDocument>();

            // Asignar PanelSettings si no está asignado
            if (panelSettings != null && _uiDocument.panelSettings == null)
                _uiDocument.panelSettings = panelSettings;

            // Asignar el UXML si no está asignado
            if (mainMenuViewAsset != null && _uiDocument.visualTreeAsset == null)
                _uiDocument.visualTreeAsset = mainMenuViewAsset;

            EnsureEventSystem();

            _isCinematicsEnabled = PlayerPrefs.GetInt("EnableCinematics", 1) == 1;
        }

        private void EnsureEventSystem()
        {
            var es = FindAnyObjectByType<UnityEngine.EventSystems.EventSystem>();
            if (es == null)
            {
                var esObj = new GameObject("EventSystem");
                es = esObj.AddComponent<UnityEngine.EventSystems.EventSystem>();
                DontDestroyOnLoad(esObj);
            }

            var standalone = es.GetComponent<UnityEngine.EventSystems.StandaloneInputModule>();
            if (standalone != null)
            {
                Destroy(standalone);
            }

            var inputModule = es.GetComponent<UnityEngine.InputSystem.UI.InputSystemUIInputModule>();
            if (inputModule == null)
            {
                inputModule = es.gameObject.AddComponent<UnityEngine.InputSystem.UI.InputSystemUIInputModule>();
            }
            inputModule.AssignDefaultActions();
        }

        private void Start()
        {
            // En Start() la UIDocument ya habrá construido el visual tree
            if (GameManager.Instance != null)
                GameManager.Instance.EnableCinematics = _isCinematicsEnabled;

            InitializeUI();
            ApplyMainMenuBackground();
            BackdropManager.Changed += ApplyMainMenuBackground;

            // Economía: misiones, barra semanal y logros escuchando los eventos de juego
            // (idempotente: si GameManager ya lo hizo, no vuelve a suscribirse)
            GambitProgress.Init();
            RefreshProgressionUI();
        }

        private void OnDestroy()
        {
            DisplaySettings.Changed -= UpdateFullscreenUI;
            BackdropManager.Changed -= ApplyMainMenuBackground;

            if (_solsticeEventsHooked)
            {
                SolsticeEvent.Changed -= RefreshSolsticeEntry;
                _solsticeEventsHooked = false;
            }

            if (!_progressEventsHooked) return;
            GambitProgress.OnChanged -= RefreshProgressionUI;
            GambitEconomy.OnProgressChanged -= RefreshProgressionUI;
            _progressEventsHooked = false;

            if (GameManager.Instance != null)
                GameManager.Instance.OnTrainingSessionFinished -= OnTrainingSessionFinished;
        }

        /// <summary>
        /// Loads the main menu background texture and applies it to the
        /// root-container element, replacing its solid background color.
        /// </summary>
        private void ApplyMainMenuBackground()
        {
            if (_root == null) return;

            // Fondos del Atelier: si el jugador equipó un fondo, ese manda;
            // si no, se conserva el fondo clásico del menú.
            Texture2D bgTex = null;
            if (BackdropManager.HasCustomSelection)
                bgTex = BackdropManager.LoadSelectedTexture();
            if (bgTex == null)
                bgTex = BoardBackgroundManager.LoadMainMenuTexture();
            if (bgTex == null)
            {
                Debug.LogWarning("[MainMenuController] No se pudo cargar el fondo del menú principal.");
                return;
            }

            // Find the root-container that holds all menu UI
            var container = _root.Q<VisualElement>("root-container");
            if (container == null)
            {
                Debug.LogWarning("[MainMenuController] root-container no encontrado.");
                return;
            }

            // Apply the texture as background image on the container itself
            var bgSprite = Sprite.Create(
                bgTex,
                new Rect(0, 0, bgTex.width, bgTex.height),
                new Vector2(0.5f, 0.5f),
                100f
            );
            container.style.backgroundImage = new StyleBackground(bgSprite);
            container.style.backgroundSize = new BackgroundSize(BackgroundSizeType.Cover);
            container.style.backgroundPositionX = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Left, new Length(50f, LengthUnit.Percent)));
            container.style.backgroundPositionY = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Top, new Length(50f, LengthUnit.Percent)));

            Debug.Log($"[MainMenuController] Fondo aplicado: {bgTex.width}x{bgTex.height}");

            // Start parallax drift coroutine
            StartCoroutine(ParallaxDrift(container));
            SpawnMainMenuParticles(_root);
            // El overlay de frames FireEmbers (ImageMagick) quedó reemplazado por
            // el sistema de brasas reworkeado de SpawnMainMenuParticles.
            // SpawnFireEmbersOverlay(_root);
        }

        /// <summary>
        /// Subtle parallax drift that slowly pans the background.
        /// </summary>
        private IEnumerator ParallaxDrift(VisualElement container)
        {
            float elapsed = 0f;
            float driftDuration = 30f; // full cycle
            float driftRange = 5f; // percent offset

            while (container != null && container.panel != null)
            {
                elapsed += Time.unscaledDeltaTime;
                float t = (Mathf.Sin(elapsed * Mathf.PI * 2f / driftDuration) + 1f) * 0.5f;
                // Parallax del ratón (suavizado) sumado al drift lento
                _parallaxMouseCurrent = Vector2.Lerp(_parallaxMouseCurrent, _parallaxMouseTarget,
                    1f - Mathf.Exp(-4f * Time.unscaledDeltaTime));
                float xPos = 50f + (t - 0.5f) * driftRange + _parallaxMouseCurrent.x * 3f;
                float yPos = 50f + Mathf.Sin(elapsed * 0.3f) * 2f + _parallaxMouseCurrent.y * 2.4f;

                container.style.backgroundPositionX = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Left, new Length(xPos, LengthUnit.Percent)));
                container.style.backgroundPositionY = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Top, new Length(yPos, LengthUnit.Percent)));

                yield return null;
            }
        }

        // -- Floating Particles (Polish) -----------------------------------
        // Rework de brasas: partículas de fuego que ASCIENDEN desde el borde
        // inferior, con núcleo caliente que se enfría al subir (blanco-ámbar ->
        // naranja -> rojo profundo), parpadeo individual y chispas volátiles
        // rápidas, más el polvo dorado en suspensión de siempre.
        private VisualElement _particlesLayer;
        private enum ParticleKind : byte { Dust = 0, Ember = 1, Spark = 2 }
        private struct ParticleData
        {
            public VisualElement element;
            public float x, y, speed, drift, phase;
            public float baseOpacity, flickerSpeed;
            public float life, lifeSpeed; // solo brasas/chispas: 1 = nacida abajo, 0 = muerta arriba
            public ParticleKind kind;
        }
        private System.Collections.Generic.List<ParticleData> _particles = new System.Collections.Generic.List<ParticleData>();

        // Paleta de brasa: el enfriamiento por altitud (life) se interpola en AnimateParticles
        private static readonly Color EmberHot  = new Color(1.00f, 0.86f, 0.55f); // núcleo casi blanco
        private static readonly Color EmberWarm = new Color(1.00f, 0.52f, 0.15f); // naranja incandescente
        private static readonly Color EmberCool = new Color(0.70f, 0.18f, 0.07f); // rojo profundo / ceniza
        private static readonly Color SparkCore = new Color(1.00f, 0.95f, 0.75f); // chispa blanca

        private void SpawnMainMenuParticles(VisualElement root)
        {
            if (root == null) return;
            _particlesLayer = root.Q<VisualElement>("main-menu-particles");
            if (_particlesLayer == null)
            {
                _particlesLayer = new VisualElement();
                _particlesLayer.name = "main-menu-particles";
                _particlesLayer.AddToClassList("main-menu-particles");
                _particlesLayer.pickingMode = PickingMode.Ignore;
                root.Insert(0, _particlesLayer);
            }
            _particlesLayer.Clear();
            _particles.Clear();

            // 1) Polvo dorado en suspensión: tres planos de profundidad (bokeh)
            SpawnDustLayer(10, "particle-far",  1.4f, 2.6f, 0.10f, 0.18f, 0.35f, 0.60f, 0.6f, 1.1f, 1.4f, 2.6f);
            SpawnDustLayer(8,  "particle-mid",  2.4f, 4.4f, 0.16f, 0.26f, 0.55f, 0.95f, 0.9f, 1.6f, 1.8f, 3.2f);
            SpawnDustLayer(6,  "particle-near", 5.0f, 9.0f, 0.10f, 0.16f, 0.90f, 1.50f, 1.4f, 2.2f, 2.2f, 3.8f);

            // 2) Brasas de fuego: nacen en la mitad inferior, ascienden y se enfrían al subir
            SpawnEmberLayer(14, "particle-ember-far",  2.0f, 3.4f, 0.30f, 0.50f, 2.0f, 3.2f, 0.7f, 1.3f);
            SpawnEmberLayer(10, "particle-ember-mid",  3.4f, 5.6f, 0.42f, 0.62f, 3.0f, 4.6f, 1.0f, 1.8f);
            SpawnEmberLayer(6,  "particle-ember-near", 6.5f, 11.0f, 0.30f, 0.45f, 4.0f, 6.0f, 1.3f, 2.2f);

            // 3) Chispas volátiles: rápidas, brillantes y de vida corta
            SpawnSparkLayer(7, "particle-spark", 1.4f, 2.6f, 0.55f, 0.85f, 20f, 34f, 2.5f, 5.0f);
            StopCoroutine(nameof(AnimateParticles));
            StartCoroutine(AnimateParticles());
        }

        private ParticleData CreateParticle(string layerClass, float size, float x, float y,
            float baseOpacity, ParticleKind kind)
        {
            var p = new VisualElement();
            p.AddToClassList("particle");
            p.AddToClassList(layerClass);
            p.pickingMode = PickingMode.Ignore;
            p.style.position = Position.Absolute;
            p.style.left = new Length(x, LengthUnit.Percent);
            p.style.top = new Length(y, LengthUnit.Percent);
            p.style.width = size;
            p.style.height = size;
            p.style.opacity = baseOpacity;
            return new ParticleData
            {
                element = p, x = x, y = y, kind = kind, baseOpacity = baseOpacity,
                phase = UnityEngine.Random.Range(0f, Mathf.PI * 2f),
                speed = 0f, drift = 0f, flickerSpeed = 1f, life = 1f, lifeSpeed = 0f
            };
        }

        private void SpawnDustLayer(int count, string layerClass, float minSize, float maxSize,
            float minOpacity, float maxOpacity, float minSpeed, float maxSpeed,
            float minDrift, float maxDrift, float minFlicker, float maxFlicker)
        {
            for (int i = 0; i < count; i++)
            {
                var p = CreateParticle(layerClass,
                    UnityEngine.Random.Range(minSize, maxSize),
                    UnityEngine.Random.Range(2f, 98f),
                    UnityEngine.Random.Range(5f, 95f),
                    UnityEngine.Random.Range(minOpacity, maxOpacity), ParticleKind.Dust);
                p.speed = UnityEngine.Random.Range(minSpeed, maxSpeed);
                p.drift = UnityEngine.Random.Range(minDrift, maxDrift);
                p.flickerSpeed = UnityEngine.Random.Range(minFlicker, maxFlicker);
                _particlesLayer.Add(p.element);
                _particles.Add(p);
            }
        }

        private void SpawnEmberLayer(int count, string layerClass, float minSize, float maxSize,
            float minOpacity, float maxOpacity, float minSpeed, float maxSpeed, float minDrift, float maxDrift)
        {
            for (int i = 0; i < count; i++)
            {
                // Sesgo vertical: la mayoría de brasas nacen en la mitad inferior
                float y = UnityEngine.Random.Range(35f, 106f);
                var p = CreateParticle(layerClass,
                    UnityEngine.Random.Range(minSize, maxSize),
                    UnityEngine.Random.Range(0f, 100f), y,
                    UnityEngine.Random.Range(minOpacity, maxOpacity), ParticleKind.Ember);
                p.speed = UnityEngine.Random.Range(minSpeed, maxSpeed);
                p.drift = UnityEngine.Random.Range(minDrift, maxDrift);
                p.flickerSpeed = UnityEngine.Random.Range(5f, 11f);
                p.lifeSpeed = p.speed / 110f; // sincronizado con el recorrido vertical (110%)
                p.life = Mathf.Clamp01((p.y + 6f) / 112f);
                _particlesLayer.Add(p.element);
                _particles.Add(p);
            }
        }

        private void SpawnSparkLayer(int count, string layerClass, float minSize, float maxSize,
            float minOpacity, float maxOpacity, float minSpeed, float maxSpeed, float minDrift, float maxDrift)
        {
            for (int i = 0; i < count; i++)
            {
                float y = UnityEngine.Random.Range(40f, 106f);
                var p = CreateParticle(layerClass,
                    UnityEngine.Random.Range(minSize, maxSize),
                    UnityEngine.Random.Range(0f, 100f), y,
                    UnityEngine.Random.Range(minOpacity, maxOpacity), ParticleKind.Spark);
                p.speed = UnityEngine.Random.Range(minSpeed, maxSpeed);
                p.drift = UnityEngine.Random.Range(minDrift, maxDrift);
                p.flickerSpeed = UnityEngine.Random.Range(14f, 24f);
                p.lifeSpeed = p.speed / 110f;
                p.life = Mathf.Clamp01((p.y + 6f) / 112f);
                _particlesLayer.Add(p.element);
                _particles.Add(p);
            }
        }

        private System.Collections.IEnumerator AnimateParticles()
        {
            float elapsed = 0f;
            while (_particlesLayer != null && _particlesLayer.panel != null)
            {
                float dt = Time.unscaledDeltaTime;
                elapsed += dt;
                for (int i = 0; i < _particles.Count; i++)
                {
                    var d = _particles[i];
                    var el = d.element;
                    if (el == null || el.panel == null) continue;

                    if (d.kind == ParticleKind.Dust)
                    {
                        // Polvo: deriva lenta hacia arriba + balanceo + brillo suave
                        d.y -= d.speed * dt;
                        if (d.y < -4f) d.y = 104f;
                        float sway = Mathf.Sin(elapsed * d.drift + d.phase) * (0.8f + d.drift * 0.6f);
                        el.style.top = new Length(d.y, LengthUnit.Percent);
                        el.style.left = new Length(WrapX(d.x + sway), LengthUnit.Percent);
                        el.style.opacity = d.baseOpacity * (0.78f + 0.22f * Mathf.Sin(elapsed * d.flickerSpeed + d.phase));
                    }
                    else
                    {
                        // Brasas y chispas: ascenso continuo; al morir reaparecen bajo el borde
                        d.y -= d.speed * dt;
                        d.life -= d.lifeSpeed * dt;
                        if (d.life <= 0f || d.y < -6f)
                        {
                            d.y = UnityEngine.Random.Range(100f, 108f);
                            d.x = UnityEngine.Random.Range(0f, 100f);
                            d.life = 1f;
                        }
                        float sway = Mathf.Sin(elapsed * d.drift + d.phase) * (d.kind == ParticleKind.Spark ? 0.6f : 1.4f);
                        el.style.top = new Length(d.y, LengthUnit.Percent);
                        el.style.left = new Length(WrapX(d.x + sway), LengthUnit.Percent);

                        float p = 1f - Mathf.Clamp01(d.life); // 0 = recién nacida (abajo) -> 1 = arriba
                        float fadeIn = Mathf.Clamp01(p / 0.10f);
                        float fadeOut = Mathf.Clamp01((1f - p) / 0.30f);
                        float flicker = 0.72f + 0.28f * Mathf.Sin(elapsed * d.flickerSpeed + d.phase);
                        el.style.opacity = d.baseOpacity * fadeIn * fadeOut * flicker;

                        if (d.kind == ParticleKind.Ember)
                        {
                            Color c = p < 0.5f
                                ? Color.Lerp(EmberHot, EmberWarm, p * 2f)
                                : Color.Lerp(EmberWarm, EmberCool, (p - 0.5f) * 2f);
                            el.style.backgroundColor = new StyleColor(c);
                        }
                        else
                        {
                            el.style.backgroundColor = new StyleColor(Color.Lerp(SparkCore, EmberWarm, p));
                        }
                    }
                    _particles[i] = d;
                }
                yield return null;
            }
        }

        private static float WrapX(float x)
        {
            if (x < 0f) x += 100f;
            else if (x > 100f) x -= 100f;
            return x;
        }

        // -- Fire Embers ImageMagick Overlay ---------------------------------
        private VisualElement _fireOverlay;
        private Sprite[] _fireSprites;
        private int _fireFrameCount = 48;

        private void SpawnFireEmbersOverlay(VisualElement root)
        {
            if (root == null) return;
            _fireOverlay = root.Q<VisualElement>("fire-embers-overlay");
            if (_fireOverlay == null)
            {
                _fireOverlay = new VisualElement();
                _fireOverlay.name = "fire-embers-overlay";
                _fireOverlay.AddToClassList("fire-embers-overlay");
                _fireOverlay.pickingMode = PickingMode.Ignore;
                if (_particlesLayer != null && _particlesLayer.parent == root)
                {
                    int idx = root.IndexOf(_particlesLayer);
                    root.Insert(idx + 1, _fireOverlay);
                }
                else
                {
                    root.Insert(0, _fireOverlay);
                }
            }
            _fireOverlay.style.position = Position.Absolute;
            _fireOverlay.style.left = 0; _fireOverlay.style.right = 0; _fireOverlay.style.bottom = 0;
            _fireOverlay.style.top = new StyleLength(StyleKeyword.Null);
            _fireOverlay.style.height = new Length(42, LengthUnit.Percent);
            _fireOverlay.style.width = new Length(100, LengthUnit.Percent);
            _fireOverlay.style.opacity = 0.52f;
            if (_fireSprites == null || _fireSprites.Length == 0)
                StartCoroutine(LoadFireEmbersFrames());
            else
                StartCoroutine(AnimateFireEmbers());
        }

        private System.Collections.IEnumerator LoadFireEmbersFrames()
        {
            var list = new System.Collections.Generic.List<Sprite>();
            for (int i = 0; i < _fireFrameCount; i++)
            {
                string path = $"FireEmbers/frame_{i:0000}";
                Sprite s = Resources.Load<Sprite>(path);
                if (s == null)
                {
                    Texture2D tex = Resources.Load<Texture2D>(path);
                    if (tex != null)
                    {
                        tex.filterMode = FilterMode.Bilinear;
                        tex.wrapMode = TextureWrapMode.Clamp;
                        tex.mipMapBias = 0f;
                        s = Sprite.Create(tex, new Rect(0, 0, tex.width, tex.height), new Vector2(0.5f, 0.5f), 100f);
                        s.name = $"frame_{i:0000}";
                        s.texture.filterMode = FilterMode.Bilinear;
                        s.texture.wrapMode = TextureWrapMode.Clamp;
                    }
                }
                else
                {
                    if (s.texture != null)
                    {
                        s.texture.filterMode = FilterMode.Bilinear;
                        s.texture.wrapMode = TextureWrapMode.Clamp;
                    }
                }
                if (s != null) list.Add(s);
                if (i % 8 == 7) yield return null;
            }
            _fireSprites = list.ToArray();
            UnityEngine.Debug.Log($"[FireEmbers] Cargados {_fireSprites.Length}/{_fireFrameCount} frames con transparencia ImageMagick");
            if (_fireSprites.Length > 0) StartCoroutine(AnimateFireEmbers());
            else UnityEngine.Debug.LogWarning("[FireEmbers] No se encontraron frames en Resources/FireEmbers");
        }

        private System.Collections.IEnumerator AnimateFireEmbers()
        {
            if (_fireOverlay == null || _fireSprites == null || _fireSprites.Length == 0) yield break;
            float fps = 8f; // more subtle, slower
            float frameTime = 1f / fps;
            int idx = 0;
            while (_fireOverlay != null && _fireOverlay.panel != null)
            {
                Sprite s = _fireSprites[idx % _fireSprites.Length];
                if (s != null)
                {
                    _fireOverlay.style.backgroundImage = new StyleBackground(s);
                    _fireOverlay.style.backgroundPositionX = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Center, new Length(0)));
                    _fireOverlay.style.backgroundPositionY = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Bottom, new Length(0)));
                }
                idx = (idx + 1) % _fireSprites.Length;
                yield return new WaitForSeconds(frameTime);
            }
        }




        public void InitializeUI()
        {
            if (_uiInitialized) return;
            if (_uiDocument == null) return;

            _root = _uiDocument.rootVisualElement;
            if (_root == null)
            {
                Debug.LogWarning("[MainMenuController] rootVisualElement es null. Verifica que VisualTreeAsset y PanelSettings estén asignados en el Inspector.");
                return;
            }

            // Breakpoints móviles: clases is-wide/is-narrow/is-short + safe area
            UiResponsive.Attach(_uiDocument, _root.Q<VisualElement>("root-container"));
            // Vistas principales
            _mainMenuView      = _root.Q<VisualElement>("main-menu-view");
            _difficultyView    = _root.Q<VisualElement>("difficulty-view");
            _settingsModalView = _root.Q<VisualElement>("settings-modal-view");
            _shopModalView     = _root.Q<VisualElement>("shop-modal-view");
            _yourPiecesModalView = _root.Q<VisualElement>("your-pieces-modal-view");
            _progressModalView   = _root.Q<VisualElement>("progress-modal-view");
            _progressClosedView  = _root.Q<VisualElement>("progress-closed-view");
            _inventoryModalView  = _root.Q<VisualElement>("inventory-modal-view");

            // Botones del Menú Principal
            _btnPlay       = _root.Q<Button>("btn-play");
            _btnYourPieces = _root.Q<Button>("btn-your-pieces");
            _btnInventory  = _root.Q<Button>("btn-inventory");
            _btnInventoryCount = _root.Q<Label>("btn-inventory-count");
            _inventoryRail = _root.Q<VisualElement>("menu-inventory-rail");
            _btnSettings   = _root.Q<Button>("btn-settings");
            _btnShop       = _root.Q<Button>("btn-shop");
            _btnProgress   = _root.Q<Button>("btn-progress");
            _btnQuit       = _root.Q<Button>("btn-quit");

            // Chip de saldo + aviso de misiones pendientes en el menú
            _menuGambitsValue  = _root.Q<Label>("menu-gambits-value");
            _btnProgressBadge  = _root.Q<Label>("btn-progress-badge");

            // Botón volver al menú
            _btnBackToMain = _root.Q<Button>("btn-back-to-main");

            // Botones de ajustes
            _btnToggleCinematics = _root.Q<Button>("btn-toggle-cinematics");
            _btnToggleMusic      = _root.Q<Button>("btn-toggle-music");
            _btnToggleFullscreen = _root.Q<Button>("btn-toggle-fullscreen");
            _lblToggleCinematics = _root.Q<Label>("lbl-toggle-cinematics");
            _lblToggleMusic      = _root.Q<Label>("lbl-toggle-music");
            _lblToggleFullscreen = _root.Q<Label>("lbl-toggle-fullscreen");
            _btnCloseSettings    = _root.Q<Button>("btn-close-settings");

            // Selectores de Música
            _btnMenuMusicPrev   = _root.Q<Button>("btn-menu-music-prev");
            _btnMenuMusicNext   = _root.Q<Button>("btn-menu-music-next");
            _btnMenuMusicOpen   = _root.Q<Button>("btn-menu-music-open");

            _btnBattleMusicPrev  = _root.Q<Button>("btn-battle-music-prev");
            _btnBattleMusicNext  = _root.Q<Button>("btn-battle-music-next");
            _btnBattleMusicOpen  = _root.Q<Button>("btn-battle-music-open");

            // Popup de Búsqueda
            _musicSearchPopup       = _root.Q<VisualElement>("music-search-popup");
            _lblMusicSearchTitle    = _root.Q<Label>("lbl-music-search-title");
            _lblMusicSearchSubtitle = _root.Q<Label>("lbl-music-search-subtitle");
            _inputMusicSearch       = _root.Q<TextField>("input-music-search");
            _scrollMusicTracks      = _root.Q<ScrollView>("scroll-music-tracks");
            _btnCloseMusicSearch    = _root.Q<Button>("btn-close-music-search");

            // Botones de tienda
            _btnCloseShop = _root.Q<Button>("btn-close-shop");

            // Registrar eventos
            _btnPlay?.RegisterCallback<ClickEvent>(_ => ShowDifficultyView());
            _btnYourPieces?.RegisterCallback<ClickEvent>(_ => OpenYourPiecesModal());
            _btnInventory?.RegisterCallback<ClickEvent>(_ => OpenInventoryModal());
            _btnSettings?.RegisterCallback<ClickEvent>(_ => OpenSettingsModal());
            _btnShop?.RegisterCallback<ClickEvent>(_ => OpenShopModal());
            _btnProgress?.RegisterCallback<ClickEvent>(_ => OpenProgressModal());
            _btnQuit?.RegisterCallback<ClickEvent>(_ => OnQuitClicked());
            _root.Q<VisualElement>("seasonpass-entry")?.RegisterCallback<ClickEvent>(evt =>
            {
                evt.StopPropagation();
                OpenSeasonPassModal();
            });

            _solsticeEntry = _root.Q<VisualElement>("solstice-entry");
            _solsticeEntryState = _root.Q<Label>("solstice-entry-state");
            _solsticeEntryBadge = _root.Q<Label>("solstice-entry-badge");
            _solsticeEntry?.RegisterCallback<ClickEvent>(evt =>
            {
                evt.StopPropagation();
                OpenSolsticeModal();
            });
            _btnBackToMain?.RegisterCallback<ClickEvent>(_ => ShowMainMenu());
            _btnToggleCinematics?.RegisterCallback<ClickEvent>(_ => ToggleCinematics());
            _btnToggleMusic?.RegisterCallback<ClickEvent>(_ => ToggleMusicEnabled());
            _btnToggleFullscreen?.RegisterCallback<ClickEvent>(_ => ToggleFullscreen());
            _btnCloseSettings?.RegisterCallback<ClickEvent>(_ => CloseSettingsModal());
            _btnCloseShop?.RegisterCallback<ClickEvent>(_ => CloseShopModal());

            _btnMenuMusicPrev?.RegisterCallback<ClickEvent>(_ => CycleMenuMusic(-1));
            _btnMenuMusicNext?.RegisterCallback<ClickEvent>(_ => CycleMenuMusic(1));
            _btnMenuMusicOpen?.RegisterCallback<ClickEvent>(_ => OpenMusicSearchPopup(true));

            _btnBattleMusicPrev?.RegisterCallback<ClickEvent>(_ => CycleBattleMusic(-1));
            _btnBattleMusicNext?.RegisterCallback<ClickEvent>(_ => CycleBattleMusic(1));
            _btnBattleMusicOpen?.RegisterCallback<ClickEvent>(_ => OpenMusicSearchPopup(false));

            _btnCloseMusicSearch?.RegisterCallback<ClickEvent>(_ => CloseMusicSearchPopup());
            _inputMusicSearch?.RegisterValueChangedCallback(evt => FilterMusicTracks(evt.newValue));

            // Enlazar sonidos SFX a todos los botones del menú
            RegisterSoundEffects();

            // Las tarjetas de dificultad las construye DifficultyCarousel (abajo).

            // Phase 8.2 — Suggestion banner
            _suggestionBanner      = _root.Q<VisualElement>("difficulty-suggestion");
            _suggestionTitle       = _root.Q<Label>("suggestion-title");
            _suggestionSubtitle    = _root.Q<Label>("suggestion-subtitle");
            _suggestionStreak      = _root.Q<Label>("suggestion-streak");
            _suggestionIcon        = _root.Q<Label>("suggestion-icon");
            _btnSuggestionAccept   = _root.Q<Button>("btn-suggestion-accept");
            _btnSuggestionDismiss  = _root.Q<Button>("btn-suggestion-dismiss");
            _btnSuggestionAccept?.RegisterCallback<ClickEvent>(_ => AcceptDifficultySuggestion());
            _btnSuggestionDismiss?.RegisterCallback<ClickEvent>(_ => DismissDifficultySuggestion());

            // Selector de partida: carrusel (dificultad → ritmo) + resumen.
            // El arranque sigue siendo OnDifficultySelected, con los campos
            // _selectedDifficulty/_selectedTimeControl que alimenta el carrusel.
            _modeCarousel = new DifficultyCarousel(_difficultyView,
                level => _selectedDifficulty = level,
                control => _selectedTimeControl = control,
                () =>
                {
                    if (_selectedDifficulty.HasValue)
                        OnDifficultySelected(_selectedDifficulty.Value);
                });

            // Inicializar ShopModal
            _shopModal = gameObject.GetComponent<ShopModal>() ?? gameObject.AddComponent<ShopModal>();
            _shopModal.Initialize(_root.Q<VisualElement>("shop-modal-view"));

            // Inicializar YourPiecesModal (catálogo: se consulta y se compra)
            _yourPiecesModal = gameObject.GetComponent<YourPiecesModal>() ?? gameObject.AddComponent<YourPiecesModal>();
            _yourPiecesModal.Initialize(_yourPiecesModalView, () => CloseYourPiecesModal());

            // Inicializar el INVENTARIO: el único sitio donde se equipa
            _inventoryModal = gameObject.GetComponent<InventoryModal>() ?? gameObject.AddComponent<InventoryModal>();
            _inventoryModal.Initialize(
                _inventoryModalView,
                onClose: () => CloseInventoryModal(),
                onToast: (message, subtitle) => _gambitToast?.Show(message, subtitle),
                onBoardEquipped: ApplyMainMenuBackground);
            ApplyInventoryButtonArt();
            SetupInventoryRail();

            if (_inventoryModalView == null)
                Debug.LogError("[MainMenuController] No existe «inventory-modal-view» en el UXML: el INVENTARIO no podrá abrirse.");

            // Inicializar la vista de Progreso (misiones, barra semanal, logros y fuentes)
            _progressModal = gameObject.GetComponent<ProgressModal>() ?? gameObject.AddComponent<ProgressModal>();
            _progressModal.Initialize(
                _progressModalView,
                onClose: () => CloseProgressModal(),
                onTraining: () => StartTrainingSession(),
                onDailyChallenge: () => StartDailyChallenge(),
                onToast: (message) => _gambitToast?.Show(message));

            // PROGRESO está en rework: la entrada abre el local cerrado, no el panel viejo.
            _progressClosed = gameObject.GetComponent<ProgressClosedView>() ?? gameObject.AddComponent<ProgressClosedView>();
            _progressClosed.Initialize(_progressClosedView, onClose: () => CloseProgressModal());
            if (_progressClosedView == null)
                Debug.LogError("[MainMenuController] No existe «progress-closed-view» en el UXML: la sección de Progreso no podrá abrirse.");

            // Toast de Gambits (escucha todas las recompensas de la economía)
            _gambitToast = gameObject.GetComponent<GambitToast>() ?? gameObject.AddComponent<GambitToast>();
            _gambitToast.Initialize(_root);

            // Pase de temporada a pantalla completa (hero banner + barra + medallones)
            _seasonPassModalView = _root.Q<VisualElement>("seasonpass-modal-view");
            _seasonPassModal = gameObject.GetComponent<SeasonPassModal>() ?? gameObject.AddComponent<SeasonPassModal>();
            _seasonPassModal.Initialize(
                _seasonPassModalView,
                onClose: () => CloseSeasonPassModal(),
                onToast: (message, subtitle) => _gambitToast?.Show(message, subtitle));
            if (_seasonPassModalView == null)
                Debug.LogError("[MainMenuController] No existe «seasonpass-modal-view» en el UXML: el pase no podrá abrirse.");

            // Canje de cierre del evento de Dulces: si quedó saldo, se
            // ofrece una sola vez convertirlo a Gambits (1 Dulce = 5 Gambits).
            _dulcesConversionModal = gameObject.GetComponent<DulcesConversionModal>()
                ?? gameObject.AddComponent<DulcesConversionModal>();
            _dulcesConversionModal.Initialize(_root.Q<VisualElement>("dulces-convert-modal-view"));

            // Aviso de nueva versión publicada en itch.io (una vez por sesión).
            _updateModal = gameObject.GetComponent<GameUpdateModal>()
                ?? gameObject.AddComponent<GameUpdateModal>();
            _updateModal.Initialize(_root.Q<VisualElement>("update-modal-view"));
            if (_root.Q<VisualElement>("update-modal-view") == null)
                Debug.LogError("[MainMenuController] No existe «update-modal-view» en el UXML: el aviso de actualización no podrá mostrarse.");

            // Calendario de invierno: 24 puertas, una por día.
            _solsticeModalView = _root.Q<VisualElement>("solstice-modal-view");
            _solsticeModal = gameObject.GetComponent<SolsticeEventModal>() ?? gameObject.AddComponent<SolsticeEventModal>();
            _solsticeModal.Initialize(
                _solsticeModalView,
                onClose: () => CloseSolsticeModal(),
                onToast: (message, subtitle) => _gambitToast?.Show(message, subtitle),
                onOpenHoliday: () => OpenHolidayModal(),
                onOpenGifts: () => OpenHolidayGiftsModal(),
                onOpenGiftTrack: () => OpenHolidayGiftTrackModal());

            // Cofre Navideño: modal propio, abierto desde el Solsticio.
            _holidayModalView = _root.Q<VisualElement>("holiday-modal-view");
            _holidayModal = gameObject.GetComponent<HolidayModal>() ?? gameObject.AddComponent<HolidayModal>();
            _holidayModal.Initialize(
                _holidayModalView,
                onClose: () => CloseHolidayModal(),
                onToast: (message, subtitle) => _gambitToast?.Show(message, subtitle));
            if (_holidayModalView == null)
                Debug.LogError("[MainMenuController] No existe «holiday-modal-view» en el UXML: el Cofre Navideño no podrá abrirse.");
            if (_solsticeModalView == null)
                Debug.LogError("[MainMenuController] No existe «solstice-modal-view» en el UXML: el Solsticio no podrá abrirse.");

            // Regalos de Navidad: modal propio, abierto desde el Solsticio.
            _holidayGiftsModalView = _root.Q<VisualElement>("holiday-gifts-modal-view");
            _holidayGiftsModal = gameObject.GetComponent<HolidayGiftsModal>() ?? gameObject.AddComponent<HolidayGiftsModal>();
            _holidayGiftsModal.Initialize(
                _holidayGiftsModalView,
                onClose: () => CloseHolidayGiftsModal(),
                onToast: (message, subtitle) => _gambitToast?.Show(message, subtitle));
            if (_holidayGiftsModalView == null)
                Debug.LogError("[MainMenuController] No existe «holiday-gifts-modal-view» en el UXML: los Regalos no podrán abrirse.");

            // Track de Regalos: modal propio, abierto desde el Solsticio.
            _holidayGiftTrackModalView = _root.Q<VisualElement>("gift-track-modal-view");
            _holidayGiftTrackModal = gameObject.GetComponent<HolidayGiftTrackModal>() ?? gameObject.AddComponent<HolidayGiftTrackModal>();
            _holidayGiftTrackModal.Initialize(
                _holidayGiftTrackModalView,
                onClose: () => CloseHolidayGiftTrackModal(),
                onToast: (message, subtitle) => _gambitToast?.Show(message, subtitle));
            if (_holidayGiftTrackModalView == null)
                Debug.LogError("[MainMenuController] No existe «gift-track-modal-view» en el UXML: el track de Regalos no podrá abrirse.");

            // Anuncios: pestaña flotante arriba a la derecha + modal con
            // Novedades y Noticias. El contenido llega del backend.
            _announcementsModalView = _root.Q<VisualElement>("announcements-modal-view");
            _announcementsModal = gameObject.GetComponent<AnnouncementsModal>() ?? gameObject.AddComponent<AnnouncementsModal>();
            _announcementsModal.Initialize(_announcementsModalView, onClose: () => CloseAnnouncementsModal());
            _announcementsEntry = _root.Q<Button>("btn-open-announcements");
            var announcementsIcon = _root.Q<Image>("ann-entry-icon");
            if (announcementsIcon != null)
            {
                announcementsIcon.sprite = AnnouncementSprites.Get("ann_reader");
                announcementsIcon.scaleMode = ScaleMode.ScaleToFit;
            }
            _announcementsEntry?.RegisterCallback<ClickEvent>(evt =>
            {
                WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
                OpenAnnouncementsModal();
            });
            if (_announcementsModalView == null)
                Debug.LogError("[MainMenuController] No existe «announcements-modal-view» en el UXML: los Anuncios no podrán abrirse.");

            // El botón PROGRESO del menú es ahora una ficha más de la botonera
            // (antes llevaba el marco ornamental de 9-slice, que solo encajaba
            // con un botón de ancho completo y lo convertía en un cartel en vez
            // de un botón). El marco sigue usándose dentro del modal.

            // La UI de progreso se repinta cuando cambia cualquier contador
            if (!_progressEventsHooked)
            {
                GambitProgress.OnChanged += RefreshProgressionUI;
                GambitEconomy.OnProgressChanged += RefreshProgressionUI;
                _progressEventsHooked = true;
            }

            if (!_solsticeEventsHooked)
            {
                SolsticeEvent.Changed += RefreshSolsticeEntry;
                _solsticeEventsHooked = true;
            }
            RefreshSolsticeEntry();

            // Asegurar SurfaceService en escena
            if (SurfaceService.Instance == null)
                new GameObject("SurfaceService").AddComponent<SurfaceService>();

            // Animaciones: vignette, stagger, ambiente del header y parallax con ratón
            ApplyMenuVignette();
            BuildStaggerLists();

            // Chapa del rail INVENTARIO: cuántas cosas tuyas hay
            UpdateInventoryBadge();
            _root.RegisterCallback<PointerMoveEvent>(OnRootPointerMove);
            if (_headerIdle == null) _headerIdle = StartCoroutine(AnimateHeaderIdle());
            if (_shineLoop == null) _shineLoop = StartCoroutine(AnimateButtonShine());

            DisplaySettings.Changed -= UpdateFullscreenUI;
            DisplaySettings.Changed += UpdateFullscreenUI;
            UpdateCinematicsUI();
            UpdateMusicToggleUI();
            UpdateMusicPreferencesUI();
            UpdateFullscreenUI();
            ShowMainMenu();
            _dulcesConversionModal?.TryShow();
            StartCoroutine(CheckForUpdatesRoutine());

            _uiInitialized = true;
            Debug.Log("[MainMenuController] UI inicializada correctamente.");
        }

        // ── Difficulty Card Binding ────────────────────────────────────────────

        // El carrusel centra un rival sin confirmarlo; queda como wrapper
        // para la sugerencia dinámica (antes elegía la tarjeta de una).
        private void SelectDifficulty(DifficultyLevel level, bool playSound = true) =>
            _modeCarousel?.CenterDifficulty(level);

        // ── Vista transitions ─────────────────────────────────────────────────

        public VisualElement UiRoot => _root;
        public VisualElement MenuContainer => _root?.Q<VisualElement>("root-container");

        public void ShowMainMenu()
        {
            if (_root == null) return;
            _root.style.display = DisplayStyle.Flex;

            bool mainVisible = _mainMenuView != null && !_mainMenuView.ClassListContains("hidden");
            bool diffVisible = _difficultyView != null && !_difficultyView.ClassListContains("hidden");

            // Paridad con el comportamiento anterior: cerrar modales de inmediato
            CloseModalImmediate(_settingsModalView);
            CloseModalImmediate(_shopModalView);
            CloseModalImmediate(_yourPiecesModalView);
            CloseModalImmediate(_inventoryModalView);
            if (_progressModalView != null && !_progressModalView.ClassListContains("hidden"))
            {
                CloseModalImmediate(_progressModalView);
                _progressModal?.OnClosed();
            }
            if (_progressClosedView != null && !_progressClosedView.ClassListContains("hidden"))
            {
                CloseModalImmediate(_progressClosedView);
                _progressClosed?.OnClosed();
            }
            if (_seasonPassModalView != null && !_seasonPassModalView.ClassListContains("hidden"))
            {
                CloseModalImmediate(_seasonPassModalView);
                _seasonPassModal?.OnClosed();
            }
            CloseModalImmediate(_solsticeModalView);
            CloseModalImmediate(_holidayModalView);
            _holidayModal?.OnClosed();
            CloseModalImmediate(_holidayGiftsModalView);
            _holidayGiftsModal?.OnClosed();
            CloseModalImmediate(_holidayGiftTrackModalView);
            _holidayGiftTrackModal?.OnClosed();
            CloseModalImmediate(_announcementsModalView);
            _announcementsModal?.OnClosed();
            _announcementsEntry?.RemoveFromClassList("hidden");
            if (WilderGambit.Audio.MusicManager.Instance != null)
            {
                WilderGambit.Audio.MusicManager.Instance.PlayMenuMusic();
            }

            if (mainVisible)
            {
                _difficultyView?.AddToClassList("hidden");
                // Primera entrada (init): reproducir el stagger del menú
                if (!_uiInitialized)
                    PlayStagger(_mainStaggerItems);
                return;
            }

            // Transición con fundido: dificultad -> menú
            TransitionToViews(diffVisible ? _difficultyView : null, _mainMenuView,
                () => _difficultyView?.AddToClassList("hidden"), _mainStaggerItems);
        }

        public void ShowDifficultyView()
        {
            if (_root == null) return;

            bool diffVisible = _difficultyView != null && !_difficultyView.ClassListContains("hidden");
            bool mainVisible = _mainMenuView != null && !_mainMenuView.ClassListContains("hidden");

            UpdateDifficultySuggestionUI();

            if (diffVisible) return;

            // Paridad con el comportamiento anterior: cerrar Ajustes, Tus Piezas e Inventario al entrar
            CloseModalImmediate(_settingsModalView);
            CloseModalImmediate(_yourPiecesModalView);
            CloseModalImmediate(_inventoryModalView);

            // El carrusel reinicia en dificultad, centrado en el último rival
            _modeCarousel?.OnViewOpened(DynamicDifficultyManager.LastDifficulty);

            // Transición con fundido: menú -> dificultad
            TransitionToViews(mainVisible ? _mainMenuView : null, _difficultyView,
                () => _mainMenuView?.AddToClassList("hidden"), _diffStaggerItems);

        }

        // -- Transiciones de vista con fundido cruzado ---------------------------

        private void TransitionToViews(VisualElement outgoing, VisualElement incoming, System.Action hideOutgoing, List<VisualElement> staggerItems)
        {
            if (_viewTransition != null)
            {
                StopCoroutine(_viewTransition);
                _viewTransition = null;
            }

            // Limpiar opacidades residuales de una transición anterior
            if (_mainMenuView != null) _mainMenuView.style.opacity = new StyleFloat(StyleKeyword.Null);
            if (_difficultyView != null) _difficultyView.style.opacity = new StyleFloat(StyleKeyword.Null);

            if (incoming == null) return;
            _viewTransition = StartCoroutine(ViewTransitionRoutine(outgoing, incoming, hideOutgoing, staggerItems));
        }

        private IEnumerator ViewTransitionRoutine(VisualElement outgoing, VisualElement incoming, System.Action hideOutgoing, List<VisualElement> staggerItems)
        {
            // 1) Fundido de salida (la transición de .view-panel dura 0.3s)
            if (outgoing != null && outgoing != incoming)
            {
                outgoing.style.opacity = 0f;
                yield return new WaitForSecondsRealtime(0.3f);
                hideOutgoing?.Invoke();
                outgoing.style.opacity = new StyleFloat(StyleKeyword.Null);
            }

            // 2) Preparar la entrada escalonada mientras la vista sigue oculta
            PlayStagger(staggerItems);

            // 3) Entrada con fundido
            incoming.RemoveFromClassList("hidden");
            incoming.style.opacity = 0f;
            yield return null;
            incoming.style.opacity = new StyleFloat(StyleKeyword.Null);

            _viewTransition = null;
        }

        // -- Entrada escalonada (stagger) ----------------------------------------

        private void PlayStagger(List<VisualElement> items, int startDelayMs = 80, int stepMs = 60)
        {
            if (items == null || items.Count == 0) return;
            int gen = ++_staggerGeneration;

            foreach (var el in items)
            {
                if (el == null) continue;
                el.RemoveFromClassList("stagger-in");
                el.AddToClassList("stagger-item");
            }

            int i = 0;
            foreach (var el in items)
            {
                if (el == null) continue;
                var target = el;
                int delay = startDelayMs + i * stepMs;
                target.schedule.Execute(() =>
                {
                    if (gen != _staggerGeneration) return;
                    target.AddToClassList("stagger-in");
                }).StartingIn(delay);
                i++;
            }

            // Retirar las clases al terminar para no pisar los estilos de hover/active
            int cleanupDelay = startDelayMs + items.Count * stepMs + 700;
            var root = _root;
            if (root == null) return;
            root.schedule.Execute(() =>
            {
                if (gen != _staggerGeneration) return;
                foreach (var el in items)
                {
                    if (el == null) continue;
                    el.RemoveFromClassList("stagger-in");
                    el.RemoveFromClassList("stagger-item");
                }
            }).StartingIn(cleanupDelay);
        }

        private void BuildStaggerLists()
        {
            _titleCrown = _root.Q<VisualElement>(className: "title-crown");
            _separatorDiamond = _root.Q<VisualElement>(className: "separator-diamond");
            _titleGlow = _root.Q<VisualElement>(className: "title-glow");

            _mainStaggerItems.Clear();
            _mainStaggerItems.Add(_titleCrown);
            _mainStaggerItems.Add(_root.Q<VisualElement>(className: "title-wrap"));
            _mainStaggerItems.Add(_root.Q<VisualElement>(className: "title-separator"));
            _mainStaggerItems.Add(_root.Q<VisualElement>(className: "main-subtitle"));
            _mainStaggerItems.Add(_btnPlay);
            _mainStaggerItems.Add(_btnYourPieces);
            // Las dos filas de fichas (Tienda/Ajustes y Progreso/Salir) entran
            // escalonadas: se recogen todas, no solo la primera.
            _mainStaggerItems.AddRange(_root.Query<VisualElement>(className: "menu-action-row").ToList());
            _mainStaggerItems.Add(_root.Q<VisualElement>("menu-inventory-rail"));
            _mainStaggerItems.Add(_root.Q<VisualElement>(className: "menu-wallet"));
            _mainStaggerItems.Add(_root.Q<VisualElement>(className: "menu-rail-left"));
            _mainStaggerItems.Add(_root.Q<VisualElement>(className: "footer-badge"));
            _mainStaggerItems.RemoveAll(v => v == null);

            _diffStaggerItems.Clear();
            _diffStaggerItems.Add(_root.Q<VisualElement>(className: "difficulty-header"));
            _diffStaggerItems.Add(_root.Q<VisualElement>("difficulty-suggestion"));
            _diffStaggerItems.Add(_root.Q<VisualElement>("dsel-stage"));
            _diffStaggerItems.Add(_root.Q<VisualElement>("dsel-summary"));
            _diffStaggerItems.Add(_root.Q<VisualElement>(className: "bottom-bar"));
            _diffStaggerItems.RemoveAll(v => v == null);
        }

        // -- Modales con fundido --------------------------------------------------

        private IEnumerator CheckForUpdatesRoutine()
        {
            UpdateCheckResult result = default;
            yield return UpdateService.Check(r => result = r);
            if (!result.ok || !result.hasUpdate) yield break;

            // No apilar el aviso sobre el canje de Dulces si está abierto.
            while (_dulcesConversionModal != null && _dulcesConversionModal.IsOpen)
                yield return null;

            _updateModal?.TryShow(result);
        }

        private void ShowModalWithFade(VisualElement modal)
        {
            if (modal == null) return;
            if (_modalHideSchedules.TryGetValue(modal, out var pendingHide))
            {
                pendingHide?.Pause();
                _modalHideSchedules.Remove(modal);
            }
            modal.style.opacity = 0f;
            modal.RemoveFromClassList("hidden");
            modal.schedule.Execute(() => modal.style.opacity = new StyleFloat(StyleKeyword.Null)).StartingIn(30);
        }

        private void HideModalWithFade(VisualElement modal)
        {
            if (modal == null || modal.ClassListContains("hidden")) return;
            modal.style.opacity = 0f;
            if (_modalHideSchedules.TryGetValue(modal, out var pendingHide))
                pendingHide.Pause();
            _modalHideSchedules[modal] = modal.schedule.Execute(() =>
            {
                modal.AddToClassList("hidden");
                modal.style.opacity = new StyleFloat(StyleKeyword.Null);
                _modalHideSchedules.Remove(modal);
            }).StartingIn(250);
        }

        private void CloseModalImmediate(VisualElement modal)
        {
            if (modal == null) return;
            if (_modalHideSchedules.TryGetValue(modal, out var pendingHide))
            {
                pendingHide?.Pause();
                _modalHideSchedules.Remove(modal);
            }
            modal.style.opacity = new StyleFloat(StyleKeyword.Null);
            modal.AddToClassList("hidden");
        }

        // -- Vignette radial generado por código ----------------------------------

        private void ApplyMenuVignette()
        {
            var vignette = _root.Q<VisualElement>("menu-vignette");
            if (vignette == null) return;

            const int size = 256;
            var tex = new Texture2D(size, size, TextureFormat.RGBA32, false)
            {
                name = "menu-vignette-tex",
                filterMode = FilterMode.Bilinear,
                wrapMode = TextureWrapMode.Clamp
            };

            var pixels = new Color32[size * size];
            for (int y = 0; y < size; y++)
            {
                float ny = (y / (float)(size - 1)) * 2f - 1f;
                for (int x = 0; x < size; x++)
                {
                    float nx = (x / (float)(size - 1)) * 2f - 1f;
                    float d = Mathf.Sqrt(nx * nx + ny * ny) * 0.70710678f; // 0 centro -> 1 esquina
                    float a = Mathf.SmoothStep(0.42f, 1f, d) * 0.8f;
                    pixels[y * size + x] = new Color32(5, 8, 15, (byte)Mathf.Clamp(Mathf.RoundToInt(a * 255f), 0, 255));
                }
            }

            tex.SetPixels32(pixels);
            tex.Apply(false);
            vignette.style.backgroundImage = new StyleBackground(Background.FromTexture2D(tex));
        }

        // -- Parallax del ratón ---------------------------------------------------

        private void OnRootPointerMove(PointerMoveEvent evt)
        {
            var panel = _root?.panel;
            if (panel == null) return;
            float w = panel.visualTree.resolvedStyle.width;
            float h = panel.visualTree.resolvedStyle.height;
            if (w <= 1f || h <= 1f) return;
            _parallaxMouseTarget.x = Mathf.Clamp(evt.position.x / w - 0.5f, -0.5f, 0.5f);
            _parallaxMouseTarget.y = Mathf.Clamp(evt.position.y / h - 0.5f, -0.5f, 0.5f);
        }

        // -- Ambiente del header: corona, diamante y halo -------------------------

        private IEnumerator AnimateHeaderIdle()
        {
            while (_root != null && _root.panel != null)
            {
                _headerIdleTime += Time.unscaledDeltaTime;
                float e = _headerIdleTime;

                // Corona: flotación vertical suave
                if (_titleCrown != null)
                    _titleCrown.style.translate = new Translate(new Length(0f, LengthUnit.Pixel), new Length(Mathf.Sin(e * 1.1f) * 4f, LengthUnit.Pixel));

                // Diamante del separador: pulso dorado
                if (_separatorDiamond != null)
                    _separatorDiamond.style.opacity = 0.5f + 0.5f * (Mathf.Sin(e * 2.1f) * 0.5f + 0.5f);

                // Halo del título: respiración lenta
                if (_titleGlow != null)
                    _titleGlow.style.opacity = 0.35f + 0.4f * (Mathf.Sin(e * 0.9f) * 0.5f + 0.5f);

                yield return null;
            }
            _headerIdle = null;
        }

        // -- Shine del botón JUGAR ------------------------------------------------

        private IEnumerator AnimateButtonShine()
        {
            while (_root != null && _root.panel != null && (_btnPlay == null || _btnPlay.panel == null))
                yield return null;
            if (_root == null || _btnPlay == null) yield break;

            var shine = _btnPlay.Q<VisualElement>(className: "btn-shine");
            if (shine == null) yield break;

            shine.style.opacity = 0f;

            while (_root != null && _root.panel != null && _btnPlay.panel != null)
            {
                // Pausa entre barridos (solo con el menú visible)
                float rest = 0f;
                while (rest < 4f)
                {
                    bool menuHidden = _mainMenuView != null && _mainMenuView.ClassListContains("hidden");
                    if (menuHidden) rest = 0f;
                    else rest += Time.unscaledDeltaTime;
                    yield return null;
                }

                float width = _btnPlay.resolvedStyle.width;
                if (width <= 1f) { yield return null; continue; }

                shine.style.opacity = 0.45f;
                float dur = 1.15f;
                float u = 0f;
                while (u < dur)
                {
                    u += Time.unscaledDeltaTime;
                    float p = Mathf.Clamp01(u / dur);
                    p = p * p * (3f - 2f * p); // smoothstep
                    shine.style.translate = new Translate(new Length(p * (width + 80f), LengthUnit.Pixel), new Length(0f, LengthUnit.Pixel));
                    yield return null;
                }

                shine.style.opacity = 0f;
                shine.style.translate = new Translate(new Length(0f, LengthUnit.Pixel), new Length(0f, LengthUnit.Pixel));
            }
            _shineLoop = null;
        }

        // -- Feedback de shake en el CTA sin selección ----------------------------

        private void UpdateDifficultySuggestionUI()
        {
            if (_suggestionBanner == null) return;
            if (DynamicDifficultyManager.TryGetSuggestedLevel(out var suggested))
            {
                _pendingSuggestedLevel = suggested;
                bool isHarder = (int)suggested > (int)DynamicDifficultyManager.LastDifficulty;
                _suggestionBanner.RemoveFromClassList("hidden");
                _suggestionBanner.RemoveFromClassList("suggestion-harder");
                _suggestionBanner.RemoveFromClassList("suggestion-easier");
                _suggestionBanner.AddToClassList(isHarder ? "suggestion-harder" : "suggestion-easier");

                if (_suggestionIcon != null) _suggestionIcon.text = isHarder ? "🔥" : "🧘";
                if (_suggestionTitle != null)
                    _suggestionTitle.text = isHarder
                        ? $"¡Racha de {DynamicDifficultyManager.WinStreak} victorias!"
                        : $"Racha de {DynamicDifficultyManager.LossStreak} derrotas";
                if (_suggestionSubtitle != null)
                {
                    var cfg = AIDifficultyPresets.GetConfig(suggested);
                    _suggestionSubtitle.text = isHarder
                        ? $"Dominas este nivel. ¿Probar {cfg.name}?"
                        : $"¿Bajar a {cfg.name} para recuperar confianza?";
                }
                if (_suggestionStreak != null)
                    _suggestionStreak.text = $"{DynamicDifficultyManager.GetStreakText()} • Sugerido: {suggested}";
                if (_btnSuggestionAccept != null) _btnSuggestionAccept.text = $"PROBAR {suggested.ToString().ToUpper()} →";
            }
            else
            {
                _suggestionBanner.AddToClassList("hidden");
            }
        }

        private void AcceptDifficultySuggestion()
        {
            DynamicDifficultyManager.AcceptSuggestion();
            WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
            SelectDifficulty(_pendingSuggestedLevel);
        }

        private void DismissDifficultySuggestion()
        {
            DynamicDifficultyManager.DismissSuggestion();
            _suggestionBanner?.AddToClassList("hidden");
            WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
        }

        public void OpenSettingsModal()
        {
            UpdateCinematicsUI();
            UpdateMusicToggleUI();
            UpdateMusicPreferencesUI();
            UpdateFullscreenUI();
            ShowModalWithFade(_settingsModalView);
            CloseMusicSearchPopup();
        }

        public void CloseSettingsModal()
        {
            HideModalWithFade(_settingsModalView);
            CloseMusicSearchPopup();
        }

        public void OpenShopModal()
        {
            ShowModalWithFade(_shopModalView);
            _shopModal?.OnShopOpened();
        }

        public void CloseShopModal()
        {
            HideModalWithFade(_shopModalView);
            _shopModal?.OnShopClosed();
        }

        // ── Pase de temporada (pantalla completa) ────────────────────────

        /// <summary>
        /// Abre el pase a pantalla completa: hero con el banner del rey, título
        /// diseñado, barra ornamental y medallones con doble vía de recompensas.
        /// </summary>
        public void OpenSeasonPassModal()
        {
            if (_seasonPassModalView == null)
                _seasonPassModalView = _root?.Q<VisualElement>("seasonpass-modal-view");
            if (_seasonPassModalView == null)
            {
                _gambitToast?.Show("🎟️ PASE DE TEMPORADA", "No se pudo abrir el pase · reintenta");
                return;
            }
            ShowModalWithFade(_seasonPassModalView);
            _seasonPassModal?.OnOpened();
            Debug.Log("[MainMenuController] Pase de temporada abierto.");
        }

        public void CloseSeasonPassModal()
        {
            HideModalWithFade(_seasonPassModalView);
            _seasonPassModal?.OnClosed();
        }

        // ── Solsticio de Escarcha (calendario de 24 puertas) ────────────────

        public void OpenSolsticeModal()
        {
            if (_solsticeModalView == null)
                _solsticeModalView = _root?.Q<VisualElement>("solstice-modal-view");
            if (_solsticeModalView == null)
            {
                _gambitToast?.Show("❄ SOLSTICIO DE ESCARCHA", "No se pudo abrir el calendario · reintenta");
                return;
            }
            ShowModalWithFade(_solsticeModalView);
            _solsticeModal?.OnOpened();
        }

        public void CloseSolsticeModal()
        {
            HideModalWithFade(_solsticeModalView);
        }

        // ── Cofre Navideño (modal propio, desde el Solsticio) ──────────────

        public void OpenHolidayModal()
        {
            if (_holidayModalView == null)
                _holidayModalView = _root?.Q<VisualElement>("holiday-modal-view");
            if (_holidayModalView == null)
            {
                _gambitToast?.Show("🎁 COFRE NAVIDEÑO", "No se pudo abrir el cofre · reintenta");
                return;
            }
            ShowModalWithFade(_holidayModalView);
            _holidayModal?.OnOpened();
        }

        public void CloseHolidayModal()
        {
            HideModalWithFade(_holidayModalView);
            _holidayModal?.OnClosed();
        }

        // ── Regalos de Navidad (modal propio, desde el Solsticio) ──────────

        public void OpenHolidayGiftsModal()
        {
            if (_holidayGiftsModalView == null)
                _holidayGiftsModalView = _root?.Q<VisualElement>("holiday-gifts-modal-view");
            if (_holidayGiftsModalView == null)
            {
                _gambitToast?.Show("🎁 REGALOS DE NAVIDAD", "No se pudieron abrir los regalos · reintenta");
                return;
            }
            ShowModalWithFade(_holidayGiftsModalView);
            _holidayGiftsModal?.OnOpened();
        }

        public void CloseHolidayGiftsModal()
        {
            HideModalWithFade(_holidayGiftsModalView);
            _holidayGiftsModal?.OnClosed();
        }

        // ── Track de Regalos (modal propio, desde el Solsticio) ─────────────

        public void OpenHolidayGiftTrackModal()
        {
            if (_holidayGiftTrackModalView == null)
                _holidayGiftTrackModalView = _root?.Q<VisualElement>("gift-track-modal-view");
            if (_holidayGiftTrackModalView == null)
            {
                _gambitToast?.Show("🎁 TRACK DE REGALOS", "No se pudo abrir el track · reintenta");
                return;
            }
            ShowModalWithFade(_holidayGiftTrackModalView);
            _holidayGiftTrackModal?.OnOpened();
        }

        public void CloseHolidayGiftTrackModal()
        {
            HideModalWithFade(_holidayGiftTrackModalView);
            _holidayGiftTrackModal?.OnClosed();
        }

        // ── Anuncios (pestaña flotante del menú) ─────────────────────────

        public void OpenAnnouncementsModal()
        {
            if (_announcementsModalView == null)
                _announcementsModalView = _root?.Q<VisualElement>("announcements-modal-view");
            if (_announcementsModalView == null)
            {
                _gambitToast?.Show("ANUNCIOS", "No se pudieron abrir los anuncios — reintenta");
                return;
            }
            _announcementsEntry?.AddToClassList("hidden");
            ShowModalWithFade(_announcementsModalView);
            _announcementsModal?.OnOpened();
        }

        public void CloseAnnouncementsModal()
        {
            HideModalWithFade(_announcementsModalView);
            _announcementsModal?.OnClosed();
            _announcementsEntry?.RemoveFromClassList("hidden");
        }

        /// <summary>
        /// Tarjeta del rail: visible desde el anuncio hasta que cierra el evento.
        /// Muestra la cuenta atrás y el número de puertas listas para cobrar.
        /// </summary>
        public void RefreshSolsticeEntry()
        {
            if (_solsticeEntry == null) return;

            bool show = SolsticeEvent.IsActive || SolsticeEvent.IsUpcoming;
            _solsticeEntry.EnableInClassList("hidden", !show);
            if (!show) return;

            int claimable = SolsticeEvent.ClaimableCount;
            if (_solsticeEntryState != null)
            {
                if (SolsticeEvent.IsUpcoming)
                {
                    int days = SolsticeEvent.DaysUntilStart;
                    _solsticeEntryState.text = days <= 0
                        ? "ABRE HOY"
                        : days == 1 ? "ABRE MAÑANA" : $"ABRE EN {days} DÍAS";
                }
                else if (claimable > 0)
                    _solsticeEntryState.text = claimable == 1
                        ? "1 PUERTA LISTA"
                        : $"{claimable} PUERTAS LISTAS";
                else if (SolsticeEvent.ClaimedCount >= SolsticeEvent.DoorCount)
                    _solsticeEntryState.text = "CALENDARIO COMPLETO";
                else
                    _solsticeEntryState.text = "JUGÁ PARA ABRIR";
            }

            if (_solsticeEntryBadge != null)
            {
                _solsticeEntryBadge.text = claimable.ToString();
                _solsticeEntryBadge.EnableInClassList("hidden", claimable <= 0);
            }
        }

        // ── Progreso (Gambits, misiones y barra semanal) ──────────────────────

        public void OpenProgressModal()
        {
            // La sección está en rework: el botón levanta el local cerrado en lugar del
            // panel viejo. Todo lo que pida abrir Progreso cae aquí, así que el contenido
            // antiguo queda inalcanzable (ni por UI ni por código).
            if (_progressClosedView == null) return;
            ShowModalWithFade(_progressClosedView);
            _progressClosed?.OnOpened();
        }

        public void CloseProgressModal()
        {
            HideModalWithFade(_progressClosedView);
            _progressClosed?.OnClosed();
            HideModalWithFade(_progressModalView);
            _progressModal?.OnClosed();
            RefreshProgressionUI();
        }

        /// <summary>Saldo en el botón PROGRESO + aviso de misiones pendientes de cobro.</summary>
        public void RefreshProgressionUI()
        {
            // El saldo va partido: el número manda y "Gambits" es el rótulo
            // secundario (lo pone la UXML, no el código).
            if (_menuGambitsValue != null)
                _menuGambitsValue.text = $"{GambitEconomy.Balance:N0}";

            // La colección también cambia cuando se compra o se equipa algo
            UpdateInventoryBadge();
            RefreshSolsticeEntry();

            // Progreso está cerrado por rework: no hay cobros pendientes que anunciar
            // en el menú. Al volver la sección, restaurar el bloque de PendingClaimsCount.
            _btnProgressBadge?.AddToClassList("hidden");
        }

        /// <summary>Abre el entrenamiento táctico sobre el tablero (5 puzzles).</summary>
        private void StartTrainingSession()
        {
            var gm = GameManager.Instance;
            if (gm == null)
            {
                _gambitToast?.Show("No hay partida en curso", "Vuelve a intentarlo");
                return;
            }

            CloseProgressModal();

            if (!gm.StartTrainingSession(PuzzleManager.TrainingSessionSize))
            {
                _gambitToast?.Show("No se pudo abrir el entrenamiento");
                return;
            }

            gm.OnTrainingSessionFinished -= OnTrainingSessionFinished;
            gm.OnTrainingSessionFinished += OnTrainingSessionFinished;

            // El tablero toma el protagonismo: se oculta el menú (igual que al empezar partida)
            if (_root != null) _root.style.display = DisplayStyle.None;
        }

        /// <summary>Abre el desafío diario (un puzzle, paga la racha de días).</summary>
        private void StartDailyChallenge()
        {
            var gm = GameManager.Instance;
            if (gm == null)
            {
                _gambitToast?.Show("No hay partida en curso", "Vuelve a intentarlo");
                return;
            }

            CloseProgressModal();

            if (!gm.StartDailyChallenge())
            {
                _gambitToast?.Show("El desafío de hoy ya está hecho");
                ShowMainMenu();
                return;
            }

            gm.OnTrainingSessionFinished -= OnTrainingSessionFinished;
            gm.OnTrainingSessionFinished += OnTrainingSessionFinished;

            if (_root != null) _root.style.display = DisplayStyle.None;
        }

        /// <summary>Fin de entrenamiento/reto: vuelve al menú y cuenta lo que se ganó.</summary>
        private void OnTrainingSessionFinished(TrainingSummary summary)
        {
            if (GameManager.Instance != null)
                GameManager.Instance.OnTrainingSessionFinished -= OnTrainingSessionFinished;

            ShowMainMenu();
            RefreshProgressionUI();

            if (summary.dailyChallenge)
            {
                if (summary.solved > 0)
                {
                    string reward = summary.gambits > 0
                        ? $"+{summary.gambits:N0} Gambits por la racha de días"
                        : "Racha de días registrada";
                    _gambitToast?.Show("🎯 ¡Desafío diario completado!", reward);
                }
                else
                {
                    // Perderlo no cierra el día: la racha y el premio siguen ahí
                    _gambitToast?.Show("🎯 Desafío diario no resuelto", "Puedes reintentarlo hoy");
                }
            }
            else if (summary.practice)
            {
                // Repetir sesión no paga: se dice claro, y por qué, para que no parezca un fallo
                _gambitToast?.Show($"🧩 Práctica: {summary.solved}/{summary.resolved} puzzles",
                                  "La sesión de hoy ya está cobrada · practicar no da Gambits");
            }
            else
            {
                string reward = summary.gambits > 0 ? $"+{summary.gambits:N0} Gambits · rating {summary.rating}" : $"Rating {summary.rating}";
                _gambitToast?.Show($"🧩 Entrenamiento: {summary.solved}/{summary.resolved} puzzles", reward);
            }

            OpenProgressModal();
        }

        public void OpenYourPiecesModal()
        {
            ShowModalWithFade(_yourPiecesModalView);
            _yourPiecesModal?.OnModalOpened();
        }

        public void CloseYourPiecesModal()
        {
            HideModalWithFade(_yourPiecesModalView);
        }

        // ── INVENTARIO (único sitio donde se equipa) ──────────────────────────

        /// <summary>Abre el inventario. <paramref name="tab"/> es opcional: "skins", "boards"…</summary>
        public void OpenInventoryModal(string tab = null)
        {
            if (_inventoryModalView == null)
            {
                Debug.LogError("[MainMenuController] El INVENTARIO no puede abrirse: falta «inventory-modal-view» en el UXML.");
                return;
            }
            if (!string.IsNullOrEmpty(tab)) _inventoryModal?.OpenTab(tab);
            ShowModalWithFade(_inventoryModalView);
            _inventoryModal?.OnOpened();
            UpdateInventoryBadge();
        }

        public void CloseInventoryModal()
        {
            HideModalWithFade(_inventoryModalView);
            UpdateInventoryBadge();
        }

        /// <summary>Chapa del rail: cuántas piezas, skins y tableros hay en la colección.</summary>
        private void UpdateInventoryBadge()
        {
            if (_btnInventoryCount == null) return;

            int size = InventoryModal.CollectionSize();
            _btnInventoryCount.text = size.ToString();
            _btnInventoryCount.EnableInClassList("hidden", size <= 0);
        }

        /// <summary>
        /// Red de seguridad del rail del INVENTARIO: el botón ya lo abre, pero si un
        /// overlay se comiera el <i>pick</i> del rail, este enganche de la raíz detecta
        /// el clic por rectángulo, lo abre igual y deja constancia del intruso.
        /// </summary>
        private void SetupInventoryRail()
        {
            if (_root == null || _inventoryRail == null) return;

            _root.RegisterCallback<ClickEvent>(evt =>
            {
                if (_btnInventory == null) return;

                var target = evt.target as VisualElement;
                bool wentToButton = target != null && (target == _btnInventory || _btnInventory.Contains(target));
                if (wentToButton) return;                                  // camino normal

                // Solo con el menú principal delante y el inventario cerrado: si no,
                // un clic sobre el modal abierto reabriría el inventario sin querer.
                if (_mainMenuView == null || _mainMenuView.ClassListContains("hidden")) return;
                if (_inventoryModalView != null && !_inventoryModalView.ClassListContains("hidden")) return;
                // Con la tienda abierta, sus clics (cards, CTA, vista previa de
                // animaciones…) los atiende la tienda: nunca son del rail.
                if (_shopModalView != null && !_shopModalView.ClassListContains("hidden")) return;
                // Cualquier otro modal (ajustes, progreso, pase, tus piezas…) cuelga de la
                // raíz, no del menú principal: sus clics nunca son del rail.
                if (target == null || !(target == _mainMenuView || _mainMenuView.Contains(target))) return;
                if (!_inventoryRail.worldBound.Contains(evt.position)) return;

                Debug.LogWarning($"[MainMenuController] El clic del rail lo atrapó «{target?.name}» ({target?.GetType().Name}): se abre el INVENTARIO igualmente.");
                OpenInventoryModal();
            });
        }

        /// <summary>Arte del macuto en el rail girado. Si el PNG no está, queda el emoji.</summary>
        private void ApplyInventoryButtonArt()
        {
            if (_root == null) return;

            Sprite backpack = InventorySprites.BackpackSprite;
            var art = _root.Q<Image>("btn-inventory-art");
            if (art != null && backpack != null)
            {
                art.sprite = backpack;
                art.scaleMode = ScaleMode.ScaleToFit;
            }
            art?.EnableInClassList("hidden", backpack == null);
            _root.Q<Label>("btn-inventory-art-fallback")?.EnableInClassList("hidden", backpack != null);
        }

        // ── Settings ──────────────────────────────────────────────────────────

        private void ToggleFullscreen()
        {
            DisplaySettings.Toggle();
            UpdateFullscreenUI();
        }

        private void UpdateFullscreenUI()
        {
            ApplySwitchState(_btnToggleFullscreen, _lblToggleFullscreen, DisplaySettings.IsFullscreen);
        }

        /// <summary>
        /// Pinta el interruptor de arte (clase is-on/is-off) y su rótulo de estado.
        /// </summary>
        private static void ApplySwitchState(Button toggle, Label stateLabel, bool on)
        {
            if (toggle != null)
            {
                toggle.EnableInClassList("is-on", on);
                toggle.EnableInClassList("is-off", !on);
            }

            if (stateLabel != null)
            {
                stateLabel.text = on ? "ACTIVADA" : "DESACTIVADA";
                stateLabel.EnableInClassList("is-off", !on);
            }
        }

        private void ToggleCinematics()
        {
            _isCinematicsEnabled = !_isCinematicsEnabled;
            PlayerPrefs.SetInt("EnableCinematics", _isCinematicsEnabled ? 1 : 0);
            PlayerPrefs.Save();
            if (GameManager.Instance != null)
                GameManager.Instance.EnableCinematics = _isCinematicsEnabled;
            UpdateCinematicsUI();
        }

        private void ToggleMusicEnabled()
        {
            if (WilderGambit.Audio.MusicManager.Instance == null) return;
            bool newState = !WilderGambit.Audio.MusicManager.Instance.IsMusicEnabled;
            WilderGambit.Audio.MusicManager.Instance.SetMusicEnabled(newState);
            UpdateMusicToggleUI();
            UpdateMusicPreferencesUI();
        }

        private void UpdateCinematicsUI()
        {
            ApplySwitchState(_btnToggleCinematics, _lblToggleCinematics, _isCinematicsEnabled);
        }

        private void UpdateMusicToggleUI()
        {
            bool isEnabled = WilderGambit.Audio.MusicManager.Instance == null
                             || WilderGambit.Audio.MusicManager.Instance.IsMusicEnabled;

            ApplySwitchState(_btnToggleMusic, _lblToggleMusic, isEnabled);
        }

        private void CycleMenuMusic(int delta)
        {
            if (WilderGambit.Audio.MusicManager.Instance == null) return;
            var names = WilderGambit.Audio.MusicManager.Instance.GetMenuTrackNames();
            if (names.Count == 0) return;

            // Mapeo: 0..Count-2 = pistas, Count-1 = Desactivada (-1)
            int current = WilderGambit.Audio.MusicManager.Instance.SelectedMenuTrackIndex;
            int total = names.Count;
            int currentIndex = current == -1 ? (total - 1) : current;

            int nextIndex = (currentIndex + delta + total) % total;
            int targetPref = nextIndex == (total - 1) ? -1 : nextIndex;

            WilderGambit.Audio.MusicManager.Instance.SetMenuTrackPreference(targetPref);
            UpdateMusicPreferencesUI();
        }

        private void CycleBattleMusic(int delta)
        {
            if (WilderGambit.Audio.MusicManager.Instance == null) return;
            var options = WilderGambit.Audio.MusicManager.Instance.GetBattleTrackOptions();
            if (options.Count == 0) return;

            int current = WilderGambit.Audio.MusicManager.Instance.SelectedBattleTrackIndex;
            int total = options.Count;
            // Mapeo: 0 = Alternar (-1), 1..total-2 = pistas (0..N-1), total-1 = Desactivada (-2)
            int currentOpt;
            if (current == -1) currentOpt = 0;
            else if (current == -2) currentOpt = total - 1;
            else currentOpt = current + 1;

            int nextOpt = (currentOpt + delta + total) % total;
            WilderGambit.Audio.MusicManager.Instance.SetBattleTrackPreference(nextOpt);
            UpdateMusicPreferencesUI();
        }

        private void UpdateMusicPreferencesUI()
        {
            if (WilderGambit.Audio.MusicManager.Instance == null) return;

            if (_btnMenuMusicOpen != null)
            {
                var menuNames = WilderGambit.Audio.MusicManager.Instance.GetMenuTrackNames();
                int current = WilderGambit.Audio.MusicManager.Instance.SelectedMenuTrackIndex;
                string name;
                if (current == -1) name = "Desactivada";
                else if (current >= 0 && current < menuNames.Count) name = menuNames[current];
                else name = "Sovereign Gambit";

                _btnMenuMusicOpen.text = name;
            }

            if (_btnBattleMusicOpen != null)
            {
                var battleOptions = WilderGambit.Audio.MusicManager.Instance.GetBattleTrackOptions();
                int current = WilderGambit.Audio.MusicManager.Instance.SelectedBattleTrackIndex;
                string name;
                if (current == -1) name = "Alternar pistas";
                else if (current == -2) name = "Desactivada";
                else if (current >= 0 && current + 1 < battleOptions.Count) name = battleOptions[current + 1];
                else name = "Alternar pistas";

                _btnBattleMusicOpen.text = name;
            }
        }

        // ── Popup de Búsqueda de Música ───────────────────────────────────────

        private void OpenMusicSearchPopup(bool forMenuMusic)
        {
            _isSearchingMenuMusic = forMenuMusic;
            if (_musicSearchPopup == null) return;

            if (_lblMusicSearchTitle != null)
                _lblMusicSearchTitle.text = forMenuMusic ? "MÚSICA DEL MENÚ" : "MÚSICA DE PARTIDA";

            if (_lblMusicSearchSubtitle != null)
                _lblMusicSearchSubtitle.text = forMenuMusic
                    ? "Selecciona la pista que sonará en el menú principal y la tienda."
                    : "Selecciona el tema que sonará durante los combates de ajedrez.";

            if (_inputMusicSearch != null)
            {
                _inputMusicSearch.value = "";
                _inputMusicSearch.Focus();
            }

            PopulateMusicTracksList("");
            _musicSearchPopup.RemoveFromClassList("hidden");
        }

        private void CloseMusicSearchPopup()
        {
            _musicSearchPopup?.AddToClassList("hidden");
        }

        private void FilterMusicTracks(string filter)
        {
            PopulateMusicTracksList(filter ?? "");
        }

        private void PopulateMusicTracksList(string filter)
        {
            if (_scrollMusicTracks == null || WilderGambit.Audio.MusicManager.Instance == null) return;
            _scrollMusicTracks.Clear();

            string searchLower = (filter ?? "").Trim().ToLowerInvariant();

            if (_isSearchingMenuMusic)
            {
                var names = WilderGambit.Audio.MusicManager.Instance.GetMenuTrackNames();
                int selected = WilderGambit.Audio.MusicManager.Instance.SelectedMenuTrackIndex;

                for (int i = 0; i < names.Count; i++)
                {
                    string trackName = names[i];
                    int prefValue = (i == names.Count - 1) ? -1 : i; // última opción es Desactivada (-1)

                    if (!string.IsNullOrEmpty(searchLower) && !trackName.ToLowerInvariant().Contains(searchLower))
                        continue;

                    bool isSelected = (selected == prefValue);
                    var card = CreateTrackCard(trackName, isSelected, () =>
                    {
                        WilderGambit.Audio.MusicManager.Instance.SetMenuTrackPreference(prefValue);
                        UpdateMusicPreferencesUI();
                        CloseMusicSearchPopup();
                    });

                    _scrollMusicTracks.Add(card);
                }
            }
            else
            {
                var options = WilderGambit.Audio.MusicManager.Instance.GetBattleTrackOptions();
                int selected = WilderGambit.Audio.MusicManager.Instance.SelectedBattleTrackIndex;

                for (int i = 0; i < options.Count; i++)
                {
                    string optName = options[i];
                    int optIndex = i;

                    if (!string.IsNullOrEmpty(searchLower) && !optName.ToLowerInvariant().Contains(searchLower))
                        continue;

                    bool isSelected;
                    if (optIndex == 0) isSelected = (selected == -1); // Alternar
                    else if (optIndex == options.Count - 1) isSelected = (selected == -2); // Desactivada
                    else isSelected = (selected == optIndex - 1);

                    var card = CreateTrackCard(optName, isSelected, () =>
                    {
                        WilderGambit.Audio.MusicManager.Instance.SetBattleTrackPreference(optIndex);
                        UpdateMusicPreferencesUI();
                        CloseMusicSearchPopup();
                    });

                    _scrollMusicTracks.Add(card);
                }
            }
        }

        private VisualElement CreateTrackCard(string title, bool isSelected, System.Action onClick)
        {
            var card = new Button();
            card.AddToClassList("track-item-card");
            if (isSelected) card.AddToClassList("track-selected");

            var label = new Label(title);
            label.AddToClassList("track-item-name");
            card.Add(label);

            if (isSelected)
            {
                var check = new Label("✓ Activa");
                check.AddToClassList("track-item-badge");
                card.Add(check);
            }

            card.RegisterCallback<ClickEvent>(_ => onClick?.Invoke());
            return card;
        }

        // ── Selector de partida ─────────────────────────────────────────────
        // Lo conduce DifficultyCarousel (carrusel + resumen). El único
        // punto de contacto con el arranque es OnDifficultySelected, abajo.

        private void OnDifficultySelected(DifficultyLevel selectedLevel)
        {
            Debug.Log($"[MainMenuController] Dificultad: {selectedLevel}, Tiempo: {_selectedTimeControl}");

            // Ocultar completamente la UI para dar paso al tablero
            if (_root != null)
                _root.style.display = DisplayStyle.None;

            if (GameManager.Instance != null)
            {
                // El modo de tiempo se guarda en el GameManager: es él quien arranca el
                // reloj al empezar, para que "Reiniciar partida" mantenga el modo elegido.
                GameManager.Instance.SetTimeControl(_selectedTimeControl);
                GameManager.Instance.StartGameWithDifficulty(selectedLevel);
            }
        }

        // ── SFX Sound Effects Registration ───────────────────────────────────

        private void RegisterSoundEffects()
        {
            if (_root == null) return;

            var allButtons = _root.Query<Button>().ToList();
            foreach (var btn in allButtons)
            {
                if (btn == null) continue;

                // Sonido de Hover (pasar cursor)
                btn.RegisterCallback<PointerEnterEvent>(_ =>
                {
                    WilderGambit.Audio.MusicManager.Instance?.PlayHoverSound();
                });

                // Sonido de Click o Volver
                bool isBackBtn = btn == _btnBackToMain || btn == _btnCloseSettings || btn == _btnCloseShop || btn == _btnCloseMusicSearch;
                btn.RegisterCallback<ClickEvent>(_ =>
                {
                    if (isBackBtn)
                        WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
                    else
                        WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
                });
            }
        }

        // ── Quit ─────────────────────────────────────────────────────────────

        private void OnQuitClicked()
        {
            Debug.Log("[MainMenuController] Saliendo del juego...");
#if UNITY_EDITOR
            UnityEditor.EditorApplication.isPlaying = false;
#else
            Application.Quit();
#endif
        }
    }
}
