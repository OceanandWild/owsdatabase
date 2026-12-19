using System.Collections.Generic;
using UnityEngine;

namespace WilderGambit.Core
{
    /// <summary>
    /// Manager estático para skins animadas. Soporta ScriptableObject + fallback hardcodeado.
    /// Persistencia vía PlayerPrefs: ownership y selección por tipo de pieza.
    /// Moneda: Gambits (int). Usa SurfaceService si existe, fallback a PlayerPrefs local.
    /// </summary>
    public static class PieceSkinManager
    {
        private const string PREF_OWNED_PREFIX = "Skin_Owned_";
        private const string PREF_SELECTED_PREFIX = "Skin_Selected_";
        private const string PREF_LOCAL_GAMBITS = "LocalGambits_Balance";

        private static PieceSkinLibrary _library;
        public static PieceSkinLibrary Library => _library;
        public static void SetLibrary(PieceSkinLibrary lib) => _library = lib;

        // ── Fallback Skins (hardcodeadas, usadas si no hay SO asignado) ──
        public struct FallbackSkin
        {
            public string id;
            public string displayName;
            public PieceType pieceType;
            public string description;
            public int price;
            public bool unlockedByDefault;
            public Color tint;
            public SkinAnimation anim;
            public SkinRarity rarity;
            public string icon;

            public FallbackSkin(string id, string name, PieceType type, string desc, int price, bool unlocked, Color tint, SkinAnimation anim, SkinRarity rarity, string icon)
            {
                this.id = id; this.displayName = name; this.pieceType = type; this.description = desc;
                this.price = price; this.unlockedByDefault = unlocked; this.tint = tint; this.anim = anim; this.rarity = rarity; this.icon = icon;
            }
        }

        public static readonly FallbackSkin[] FallbackSkins = new FallbackSkin[]
        {
            new FallbackSkin("skin_knight_fire",     "Forja Ígnea",        PieceType.Knight, "Caballo envuelto en llamas. Respiración ígnea + brasas flotantes.", 0,    true,  new Color(1f, 0.52f, 0.15f), SkinAnimation.Fire,     SkinRarity.Rare,      "🔥"),
            new FallbackSkin("skin_bishop_frost",    "Escarcha Eterna",    PieceType.Bishop, "Alfil glacial con aura helada y brillo cristalino.",         650,  false, new Color(0.55f, 0.85f, 1f),   SkinAnimation.Ice,      SkinRarity.Rare,      "❄️"),
            new FallbackSkin("skin_queen_shadow",    "Espectro Umbrío",    PieceType.Queen,  "Dama sombría que pulsa con energía espectral.",              1200, false, new Color(0.65f, 0.45f, 0.85f), SkinAnimation.Spectral, SkinRarity.Epic,      "🌫️"),
            new FallbackSkin("skin_king_solar",      "Aura Solar",         PieceType.King,   "Rey dorado con respiración solar y destellos.",               1000, false, new Color(1f, 0.85f, 0.35f),  SkinAnimation.Solar,    SkinRarity.Epic,      "☀️"),
            new FallbackSkin("skin_rook_abyss",      "Vórtice Abisal",     PieceType.Rook,   "Torre abisal con remolino oceánico.",                         700,  false, new Color(0.25f, 0.55f, 0.85f), SkinAnimation.Abyssal,  SkinRarity.Rare,      "🌊"),
            new FallbackSkin("skin_pawn_sprout",     "Brote Silvestre",    PieceType.Pawn,   "Peón silvestre con hojas que brotan y caen.",                 400,  false, new Color(0.45f, 0.85f, 0.35f), SkinAnimation.Breathing, SkinRarity.Common,   "🌿"),
            new FallbackSkin("skin_necro_pulse",     "Luz Necrótica",      PieceType.NecromancerBishop, "Nigromante con pulso necrótico verde esmeralda.",  900,  false, new Color(0.35f, 0.95f, 0.55f), SkinAnimation.Necrotic, SkinRarity.Epic,      "💀"),
            new FallbackSkin("skin_knight_obsidian", "Centinela Obsidiana",PieceType.Knight, "Caballo de obsidiana con ascuas flotantes.",                  750,  false, new Color(0.22f, 0.22f, 0.28f), SkinAnimation.Embers,  SkinRarity.Rare,      "🗿"),
            // ── Colección SKINS (solo visuales, sin pasiva ni ventaja) ──
            new FallbackSkin("skin_pawn_golden",   "Legión Dorada",      PieceType.Pawn,   "Peón con baño dorado de la guardia del palacio. Brillo cálido al respirar.", 350,  false, new Color(1f, 0.78f, 0.30f),  SkinAnimation.Breathing, SkinRarity.Uncommon,  "🛡️"),
            new FallbackSkin("skin_knight_storm", "Corcel de Tormenta", PieceType.Knight, "Caballo envuelto en arcos voltaicos azules. Crepita al moverse.",            1200, false, new Color(0.35f, 0.60f, 1f),   SkinAnimation.Spectral, SkinRarity.Epic,      "⛈️"),
            new FallbackSkin("skin_bishop_gilded","Catedral Dorada",    PieceType.Bishop, "Alfil de vitral consagrado con halo solar suave.",                          1600, false, new Color(0.98f, 0.88f, 0.65f), SkinAnimation.Solar,     SkinRarity.Legendary, "🕯️"),
            new FallbackSkin("skin_rook_crimson", "Bastión Carmesí",    PieceType.Rook,   "Torre de piedra roja con brasas vivas en las almenas.",                      750,  false, new Color(0.78f, 0.20f, 0.24f), SkinAnimation.Embers,    SkinRarity.Rare,      "🏰"),
            new FallbackSkin("skin_queen_roses",  "Jardín de Rosas",     PieceType.Queen,  "Dama coronada de pétalos con respiración primaveral.",                      1800, false, new Color(0.96f, 0.45f, 0.60f), SkinAnimation.Breathing, SkinRarity.Legendary, "🌹"),
            new FallbackSkin("skin_king_eclipse", "Eclipse Eterno",      PieceType.King,   "Rey de obsidiana coronado por un eclipse violeta.",                        2500, false, Color.white, SkinAnimation.None,  SkinRarity.Mythic,    "🌑"),
            new FallbackSkin("skin_king_igneous", "Rey Ígneo",           PieceType.King,   "Rey forjado en el corazón de la fragua. Respiración de fuego y brasas.",     3000, false, new Color(1f, 0.45f, 0.12f),       SkinAnimation.Fire,      SkinRarity.Mythic,    "👑"),
            new FallbackSkin("skin_necro_lunar",  "Marea Lunar",         PieceType.NecromancerBishop, "Nigromante bañado en luz de luna con pulso espectral frío.",   650,  false, new Color(0.70f, 0.85f, 1f),   SkinAnimation.Spectral,  SkinRarity.Rare,      "🌙"),
            // ── El Solsticio de Escarcha (evento de invierno, exclusivas) ──
            new FallbackSkin("skin_king_solstice",   "Rey del Solsticio", PieceType.King,   "Corona de carámbano y brasa viva. El fuego que cruza la noche más larga.", 0, false, new Color(0.74f, 0.90f, 1f),  SkinAnimation.Ice,    SkinRarity.Legendary, "👑"),
            new FallbackSkin("skin_queen_snow",      "Dama de la Nieve",  PieceType.Queen,  "Manto de nieve y cristal. Deja copos quietos en el aire.",                 0, false, new Color(0.88f, 0.94f, 1f),  SkinAnimation.Ice,    SkinRarity.Legendary, "❄️"),
            new FallbackSkin("skin_knight_reindeer", "Caballo Reno",      PieceType.Knight, "Corcel de la tormenta con astas de escarcha.",                             0, false, new Color(0.62f, 0.78f, 0.98f), SkinAnimation.Spectral, SkinRarity.Epic,  "🦌"),
            new FallbackSkin("skin_pawn_coal",       "Peón del Carbón",   PieceType.Pawn,   "Obsidiana con vetas de brasa. El último rescoldo del solsticio.",          0, false, new Color(0.38f, 0.32f, 0.30f), SkinAnimation.Embers, SkinRarity.Epic,      "🪨"),
            // ── Set navideño (arte propio hwp_*) ──
            new FallbackSkin("skin_king_santa",       "Rey Santa",         PieceType.King,   "Corona de terciopelo rojo con piel blanca, cascabeles y acebo.",              1800, false, new Color(0.95f, 0.32f, 0.28f), SkinAnimation.Embers,   SkinRarity.Legendary, "🎅"),
            new FallbackSkin("skin_rook_picahielos",  "Torre Picahielos",  PieceType.Rook,   "Torre de hielo azul con un picahielo de acero en las almenas.",            1200, false, new Color(0.45f, 0.75f, 1f),    SkinAnimation.Ice,      SkinRarity.Epic,      "🧊"),
            new FallbackSkin("skin_knight_krampus",   "Caballo Krampus",   PieceType.Knight, "Corcel oscuro de cuernos retorcidos, cadenas y cascabeles.",              1200, false, new Color(0.65f, 0.55f, 0.80f), SkinAnimation.Spectral, SkinRarity.Epic,      "👹"),
            new FallbackSkin("skin_knight_icelord",   "Icelord Knight",    PieceType.Knight, "Corcel de hielo cristalino con cresta de carámbanos y copo grabado en el pedestal.", 0, false, new Color(0.62f, 0.85f, 1f), SkinAnimation.Ice, SkinRarity.Mythic, "❄️"),
            // Track de Regalos: el contenedor mayor del Solsticio. No se vende ni sale del cofre.
            new FallbackSkin("skin_rook_gingerbread","Torre de Jengibre", PieceType.Rook,   "Pan de jengibre, glaseado y chispas de azúcar. La torre más alta del invierno.", 0, false, new Color(0.80f, 0.52f, 0.28f), SkinAnimation.Gingerbread, SkinRarity.Mythic, "🍪"),
            // ── Temporada 2 «Choque de Mitologías»: griegas ──
            new FallbackSkin("skin_pawn_hoplite",    "Hoplita Espartano", PieceType.Pawn,   "Peón con casco corintio de cresta carmesí y escudo hoplita en el collar.",   350,  false, new Color(1f, 0.76f, 0.32f),    SkinAnimation.Breathing, SkinRarity.Uncommon,  "🛡️"),
            new FallbackSkin("skin_knight_pegasus",  "Pegaso",            PieceType.Knight, "Corcel alado de obsidiana con brida de laurel dorado.",                      750,  false, new Color(0.82f, 0.88f, 1f),    SkinAnimation.Spectral,  SkinRarity.Rare,      "🐎"),
            new FallbackSkin("skin_bishop_apollo",   "Oráculo de Apolo",  PieceType.Bishop, "Alfil consagrado al dios del sol, con rayos dorados, lira y laurel.",       650,  false, new Color(1f, 0.85f, 0.38f),    SkinAnimation.Solar,     SkinRarity.Rare,      "☀️"),
            new FallbackSkin("skin_rook_parthenon",  "Partenón",          PieceType.Rook,   "Torre marmórea con columnas y frontón griego entre las almenas.",           900,  false, new Color(0.93f, 0.89f, 0.78f), SkinAnimation.Breathing, SkinRarity.Epic,      "🏛️"),
            new FallbackSkin("skin_queen_athena",    "Atenea",            PieceType.Queen,  "Dama con yelmo corintio, cresta de plumas de búho y olivo broncíneo.",      1800, false, new Color(0.45f, 0.62f, 1f),    SkinAnimation.Spectral,  SkinRarity.Legendary, "🦉"),
            new FallbackSkin("skin_king_zeus",       "Zeus del Olimpo",   PieceType.King,   "Rey coronado entre nubes de tormenta y rayos del Olimpo.",                 3000, false, new Color(0.72f, 0.66f, 1f),    SkinAnimation.Spectral,  SkinRarity.Mythic,    "⚡"),
            // ── Temporada 2 «Choque de Mitologías»: nórdicas ──
            new FallbackSkin("skin_pawn_draugr",     "Draugr",            PieceType.Pawn,   "Peón no-muerto con yelmo de hierro agrietado y escarcha en la armadura.",   350,  false, new Color(0.42f, 0.95f, 0.58f), SkinAnimation.Necrotic,  SkinRarity.Uncommon,  "💀"),
            new FallbackSkin("skin_knight_valkyrie", "Valquiria",         PieceType.Knight, "Corcel con cresta alada de valquiria, lanza y escudo redondo.",             1200, false, new Color(0.58f, 0.74f, 1f),   SkinAnimation.Spectral,  SkinRarity.Epic,      "⚔️"),
            new FallbackSkin("skin_bishop_odin",     "Odín, el Padre",    PieceType.Bishop, "Alfil de cuervos con gema de ojo único, lanza y runas talladas.",          1600, false, new Color(0.55f, 0.50f, 0.78f), SkinAnimation.Spectral,  SkinRarity.Legendary, "🐦"),
            new FallbackSkin("skin_rook_bifrost",    "Bifröst",           PieceType.Rook,   "Torre-puente de hielo oscuro con cintas de aurora y cristal arcoíris.",    700,  false, new Color(0.45f, 0.85f, 0.90f), SkinAnimation.Spectral,  SkinRarity.Rare,      "🌈"),
            new FallbackSkin("skin_queen_freyja",    "Freyja",            PieceType.Queen,  "Dama con capa de plumas de halcón, turquesas y torque dorado.",            1200, false, new Color(0.35f, 0.90f, 0.72f), SkinAnimation.Breathing, SkinRarity.Epic,      "🌙"),
            new FallbackSkin("skin_king_thor",       "Thor, el Trueno",   PieceType.King,   "Rey con corona crepitante de rayos azules y el martillo grabado en el collar.", 3000, false, new Color(0.40f, 0.62f, 1f), SkinAnimation.Solar,     SkinRarity.Mythic,    "🔨"),
        };

        /// <summary>
        /// Skins con ARTE PROPIO (no solo tinte): el valor es el nombre del lote
        /// <c>Resources/Pieces/FullArt/hwp_*</c>. BoardView reemplaza el sprite de
        /// la pieza cuando la skin equipada está aquí; las demás siguen siendo tinte + aura.
        /// </summary>
        private static readonly Dictionary<string, string> ArtSkinPaths = new Dictionary<string, string>
        {
            // Eclipse Eterno pasó de tinte a full-art para que el tablero use la
            // misma pieza que los frames de movimiento / jaque mate.
            { "skin_king_eclipse",     PieceArt.KingEclipseArt     },
            // Set del Solsticio: cada pieza tiene su propio full-art, con el
            // lado negro horneado a partir del arte base.
            { "skin_king_solstice",    "hwp_king_solstice" },
            { "skin_queen_snow",       "hwp_queen_snow" },
            { "skin_knight_reindeer",  "hwp_knight_reindeer" },
            { "skin_pawn_coal",        "hwp_pawn_coal" },
            // Set navideño: mismo lote full-art, con su lado negro horneado.
            { "skin_king_santa",       "hwp_king_santa" },
            { "skin_rook_picahielos",  "hwp_rook_picahielos" },
            { "skin_knight_krampus",   "hwp_knight_krampus" },
            { "skin_knight_icelord",   "hwp_knight_icelord" },
            // Mítica del Track de Regalos: torre de galleta con lado chocolate.
            { "skin_rook_gingerbread", "hwp_rook_gingerbread" },
        };

        /// <summary>
        /// Skins que solo se consiguen subiendo el Pase de Temporada. No salen en
        /// el Atelier ni se compran con Gambits: el inventario las agrupa aparte
        /// y, mientras no se posean, solo muestran de dónde salen.
        /// </summary>
        private static readonly HashSet<string> PassExclusiveSkinIds = new HashSet<string>
        {
            // ── Pase de Temporada (Vía libre + Vía real) ──
            // Se cobran subiendo de nivel; no deben venderse en el Atelier.
            "skin_pawn_golden",     // Vía libre
            "skin_pawn_sprout",     // Vía libre
            "skin_bishop_frost",    // Vía real
            "skin_necro_pulse",     // Vía real
            "skin_rook_abyss",      // Vía real
            "skin_knight_obsidian", // Vía real
            "skin_king_solar",      // Vía real
            "skin_queen_shadow",    // Vía real
            "skin_knight_storm",    // Vía real
            "skin_rook_crimson",    // Vía real
            "skin_necro_lunar",     // Vía real
            "skin_king_igneous",    // Vía libre · nivel 30
            // ── T2 «Choque de Mitologías» (01/01/2027) ──
            "skin_pawn_hoplite",    // Vía libre T2
            "skin_bishop_apollo",   // Vía libre T2
            "skin_rook_bifrost",    // Vía libre T2
            "skin_king_zeus",       // Vía libre T2 · nivel 30
            "skin_pawn_draugr",     // Vía real T2
            "skin_knight_pegasus",  // Vía real T2
            "skin_bishop_odin",     // Vía real T2
            "skin_rook_parthenon",  // Vía real T2
            "skin_knight_valkyrie", // Vía real T2
            "skin_queen_athena",    // Vía real T2
            "skin_queen_freyja",    // Vía real T2
            "skin_king_thor",       // Vía real T2 · nivel 30
        };

        /// <summary>¿La skin es recompensa del Pase de temporada? (no se vende con Gambits)</summary>
        public static bool IsPassExclusiveSkin(int index) => PassExclusiveSkinIds.Contains(GetSkinId(index) ?? "");

        /// <summary>
        /// Skins exclusivas del Solsticio de Escarcha. Solo salen de las puertas
        /// del calendario: no se venden en el Atelier ni en el pase.
        /// </summary>
        private static readonly HashSet<string> EventExclusiveSkinIds = new HashSet<string>
        {
            "skin_king_solstice",
            "skin_queen_snow",
            "skin_knight_reindeer",
            "skin_pawn_coal",
        };

        /// <summary>¿La skin es exclusiva del evento de invierno?</summary>
        public static bool IsEventExclusiveSkin(int index) => EventExclusiveSkinIds.Contains(GetSkinId(index) ?? "");

        /// <summary>
        /// Skins exclusivas de Navidad: los 3 premios mayores del Cofre
        /// Navideño (ver HolidayGacha), la mítica Icelord Knight, que solo
        /// sale de los regalos (ver HolidayGifts), y la Torre de Jengibre
        /// del track de Regalos. No se venden en el Atelier ni salen en el pase.
        /// </summary>
        private static readonly HashSet<string> HolidayExclusiveSkinIds = new HashSet<string>
        {
            "skin_king_santa",
            "skin_rook_picahielos",
            "skin_knight_krampus",
            "skin_knight_icelord",
            "skin_rook_gingerbread",   // Track de Regalos · contenedor 06
        };

        /// <summary>¿La skin es exclusiva del Cofre Navideño?</summary>
        public static bool IsHolidayExclusiveSkin(int index) => HolidayExclusiveSkinIds.Contains(GetSkinId(index) ?? "");

        /// <summary>¿La skin (por id) es exclusiva del Cofre Navideño?</summary>
        public static bool IsHolidayExclusiveById(string skinId) => !string.IsNullOrEmpty(skinId) && HolidayExclusiveSkinIds.Contains(skinId);

        /// <summary>¿Alguna skin equipada pertenece al set del Solsticio?</summary>
        public static bool HasSolsticeSetEquipped()
        {
            for (int i = 0; i < Count; i++)
                if (IsEventExclusiveSkin(i) && IsEquipped(i)) return true;
            return false;
        }

        /// <summary>Nombre del arte propio (<c>hwp_*</c>) de una skin, o null si es de tinte.</summary>
        public static string GetSkinArtName(string skinId)
        {
            if (string.IsNullOrEmpty(skinId)) return null;
            return ArtSkinPaths.TryGetValue(skinId, out string art) ? art : null;
        }

        /// <summary>¿La skin trae arte propio? (activa el reemplazo de sprite en el tablero)</summary>
        public static bool IsArtSkin(string skinId) => GetSkinArtName(skinId) != null;

        public static int Count => _library != null ? _library.Count : FallbackSkins.Length;

        public static string GetSkinId(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.skinId; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].id;
            return null;
        }

        public static string GetSkinName(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.displayName; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].displayName;
            return "Skin";
        }

        public static string GetSkinDescription(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.description; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].description;
            return "";
        }

        public static PieceType GetSkinPieceType(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.pieceType; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].pieceType;
            return PieceType.Knight;
        }

        public static int GetSkinPrice(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.priceGambits; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].price;
            return 9999;
        }

        public static bool GetSkinUnlockedByDefault(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.unlockedByDefault; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].unlockedByDefault;
            return false;
        }

        public static Color GetSkinTint(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.tintColor; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].tint;
            return Color.white;
        }

        public static SkinAnimation GetSkinAnimation(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.animationId; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].anim;
            return SkinAnimation.None;
        }

        public static SkinRarity GetSkinRarity(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.rarity; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].rarity;
            return SkinRarity.Common;
        }

        public static string GetSkinIcon(int index)
        {
            if (_library != null) { var c = _library.GetSkin(index); if (c != null) return c.iconEmoji; }
            if (index >= 0 && index < FallbackSkins.Length) return FallbackSkins[index].icon;
            return "✨";
        }

        // Caché de miniaturas cargadas desde Resources/Skins/<skinId>.png.
        // El fallo también se cachea (null) para no reintentar Resources.Load en caliente.
        private static readonly Dictionary<string, Texture2D> _thumbCache = new Dictionary<string, Texture2D>();
        private static readonly HashSet<string> _thumbMiss = new HashSet<string>();

        // Con "Fast Play Mode" (sin recarga de dominio) los estáticos sobreviven entre
        // Plays: un fallo transitorio (p. ej. reimport de los PNG en curso) envenenaba
        // la caché de fallos y las skins quedaban en sprite base para siempre.
        // Se reintenta limpio en cada ejecución.
        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        private static void ResetThumbnailCache()
        {
            _thumbCache.Clear();
            _thumbMiss.Clear();
        }

        public static Texture2D GetSkinThumbnail(int index)
        {
            if (_library != null)
            {
                var c = _library.GetSkin(index);
                if (c != null && c.thumbnailTexture != null) return c.thumbnailTexture;
            }
            // Fallback: arte 2D en Resources/Skins/<skinId>.png (sin .asset ni escena).
            // Orden como BoardBackgroundManager: disco (Editor, no depende del tipo
            // de importación) y luego Resources (builds, vale Textura o Sprite).
            string id = GetSkinId(index);
            if (string.IsNullOrEmpty(id)) return null;
            if (_thumbCache.TryGetValue(id, out Texture2D cached)) return cached;
            if (_thumbMiss.Contains(id)) return null;

            // 1) Skins con arte propio full-art (Resources/Pieces/FullArt).
            string artName = GetSkinArtName(id);
            Texture2D tex = !string.IsNullOrEmpty(artName) ? PieceArt.LoadTexture(artName) : null;
            // 2) Arte 2D en Resources/Skins/<skinId>.png (sin .asset ni escena).
            // Orden como BoardBackgroundManager: disco (Editor, no depende del tipo
            // de importación) y luego Resources (builds, vale Textura o Sprite).
            if (tex == null) tex = LoadSkinArtFromDisk(id) ?? LoadSkinArtFromResources(id);
            if (tex != null) _thumbCache[id] = tex;
            else
            {
                _thumbMiss.Add(id);
                Debug.LogWarning($"[PieceSkinManager] Sin arte para «{id}»: " +
                                 $"se esperaba {(artName != null ? $"Resources/Pieces/{PieceArt.Folder}/{artName}.png" : $"Resources/Skins/{id}.png")}: " +
                                 "la tienda muestra el sprite base.");
            }
            return tex;
        }

        /// <summary>Carga directa del PNG desde disco: no depende del tipo de importación.</summary>
        private static Texture2D LoadSkinArtFromDisk(string skinId)
        {
            try
            {
                string path = System.IO.Path.Combine(Application.dataPath, "Resources/Skins", skinId + ".png");
                if (!System.IO.File.Exists(path)) return null;
                byte[] bytes = System.IO.File.ReadAllBytes(path);
                var tex = new Texture2D(2, 2, TextureFormat.RGBA32, false);
                if (tex.LoadImage(bytes))
                {
                    tex.filterMode = FilterMode.Bilinear;
                    return tex;
                }
            }
            catch { /* un PNG roto no tumba la tienda */ }
            return null;
        }

        /// <summary>Vía Resources (builds): vale tanto importada como Textura como Sprite.</summary>
        private static Texture2D LoadSkinArtFromResources(string skinId)
        {
            try
            {
                Texture2D tex = Resources.Load<Texture2D>("Skins/" + skinId);
                if (tex != null) return tex;
                Sprite spr = Resources.Load<Sprite>("Skins/" + skinId);
                if (spr != null && spr.texture != null) return spr.texture;
                Sprite[] all = Resources.LoadAll<Sprite>("Skins/" + skinId);
                if (all != null)
                {
                    foreach (Sprite s in all)
                        if (s != null && s.texture != null) return s.texture;
                }
            }
            catch { /* idem */ }
            return null;
        }

        // ── Ownership ──
        public static bool IsOwned(int index)
        {
            if (GetSkinUnlockedByDefault(index)) return true;
            string id = GetSkinId(index);
            if (string.IsNullOrEmpty(id)) return false;
            return PlayerPrefs.GetInt(PREF_OWNED_PREFIX + id, 0) == 1;
        }

        public static bool IsOwnedById(string skinId)
        {
            if (string.IsNullOrEmpty(skinId)) return false;
            int idx = GetIndexById(skinId);
            if (idx >= 0 && GetSkinUnlockedByDefault(idx)) return true;
            return PlayerPrefs.GetInt(PREF_OWNED_PREFIX + skinId, 0) == 1;
        }

        public static int GetIndexById(string skinId)
        {
            if (_library != null) { int i = _library.GetIndexById(skinId); if (i >= 0) return i; }
            for (int i = 0; i < FallbackSkins.Length; i++) if (FallbackSkins[i].id == skinId) return i;
            return -1;
        }

        public static void OwnSkin(int index)
        {
            string id = GetSkinId(index);
            if (!string.IsNullOrEmpty(id))
            {
                PlayerPrefs.SetInt(PREF_OWNED_PREFIX + id, 1);
                PlayerPrefs.Save();
            }
        }

        /// <summary>
        /// QA: revoca la propiedad de una skin (y la quita si estaba puesta) para
        /// poder recomprarla.
        /// </summary>
        public static void DebugRevokeOwnership(string skinId)
        {
            if (string.IsNullOrEmpty(skinId)) return;

            PlayerPrefs.DeleteKey(PREF_OWNED_PREFIX + skinId);
            PlayerPrefs.Save();

            int index = GetIndexById(skinId);
            if (index >= 0 && IsEquipped(index)) UnequipSkin(GetSkinPieceType(index));
        }

        // ── Selection ──
        private static string SelectedKey(PieceType type) => PREF_SELECTED_PREFIX + type.ToString();

        public static string GetSelectedSkinId(PieceType type)
        {
            return PlayerPrefs.GetString(SelectedKey(type), "");
        }

        public static bool IsEquipped(int index)
        {
            PieceType type = GetSkinPieceType(index);
            string selected = GetSelectedSkinId(type);
            string id = GetSkinId(index);
            return !string.IsNullOrEmpty(selected) && selected == id;
        }

        public static void EquipSkin(int index)
        {
            if (!IsOwned(index)) return;
            PieceType type = GetSkinPieceType(index);
            string id = GetSkinId(index);
            PlayerPrefs.SetString(SelectedKey(type), id);
            PlayerPrefs.Save();
            Debug.Log($"[PieceSkinManager] Equipada skin {id} para {type}");
        }

        public static void UnequipSkin(PieceType type)
        {
            PlayerPrefs.DeleteKey(SelectedKey(type));
            PlayerPrefs.Save();
        }

        public static PieceSkinConfig GetEquippedConfig(PieceType type)
        {
            string id = GetSelectedSkinId(type);
            if (string.IsNullOrEmpty(id)) return null;
            if (_library != null) return _library.GetSkinById(id);
            return null;
        }

        public static FallbackSkin? GetEquippedFallback(PieceType type)
        {
            string id = GetSelectedSkinId(type);
            if (string.IsNullOrEmpty(id)) return null;
            for (int i = 0; i < FallbackSkins.Length; i++)
                if (FallbackSkins[i].id == id) return FallbackSkins[i];
            return null;
        }

        // ── Currency ── sincronizada con Surface ──
        public static int GetLocalGambits()
        {
            // Si hay sesión Surface, usar el saldo real de la cuenta (0 en la captura)
            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc != null && svc.IsLoggedIn && svc.CurrentUser != null)
            {
                return Mathf.RoundToInt(svc.CurrentUser.gambits);
            }
            // Fallback offline: PlayerPrefs local (solo si no hay sesión)
            if (!PlayerPrefs.HasKey(PREF_LOCAL_GAMBITS))
            {
                PlayerPrefs.SetInt(PREF_LOCAL_GAMBITS, 0);
                PlayerPrefs.Save();
            }
            return PlayerPrefs.GetInt(PREF_LOCAL_GAMBITS, 0);
        }

        public static void SetLocalGambits(int value)
        {
            // Sincroniza tanto PlayerPrefs como el CurrentUser en memoria para que el HUD se actualice al instante
            PlayerPrefs.SetInt(PREF_LOCAL_GAMBITS, value);
            PlayerPrefs.Save();
            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc != null && svc.CurrentUser != null)
            {
                svc.CurrentUser.gambits = value;
            }
        }

        /// <summary>Suma (o resta) Gambits al saldo y lo sincroniza con Surface en memoria.</summary>
        public static void AddLocalGambits(int delta)
        {
            if (delta == 0) return;
            SetLocalGambits(Mathf.Max(0, GetLocalGambits() + delta));
        }

        public static bool CanAfford(int index)
        {
            return GetLocalGambits() >= GetSkinPrice(index);
        }

        public static bool TryPurchase(int index)
        {
            if (IsOwned(index)) return true;
            int price = GetSkinPrice(index);
            int balance = GetLocalGambits();
            if (balance < price) return false;
            // Descontar y sincronizar con Surface + fallback
            SetLocalGambits(balance - price);
            OwnSkin(index);
            Debug.Log($"[PieceSkinManager] Compra skin {GetSkinId(index)} por {price}G. Restante: {balance - price} (saldo Surface sincronizado)");
            return true;
        }

        /// <summary>Refresca el saldo local desde Surface tras login/refresh.</summary>
        public static void SyncFromSurface()
        {
            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc != null && svc.IsLoggedIn && svc.CurrentUser != null)
            {
                int serverGambits = Mathf.RoundToInt(svc.CurrentUser.gambits);
                PlayerPrefs.SetInt(PREF_LOCAL_GAMBITS, serverGambits);
                PlayerPrefs.Save();
            }
        }

        // ── Helpers ──
        // Paleta unificada Atelier: COMÚN gris, POCO COMÚN verde, RARA azul,
        // ÉPICA púrpura, LEGENDARIA amarilla, MÍTICA roja.
        public static string RarityLabel(SkinRarity r)
        {
            switch (r)
            {
                case SkinRarity.Common: return "COMÚN";
                case SkinRarity.Uncommon: return "POCO COMÚN";
                case SkinRarity.Rare: return "RARA";
                case SkinRarity.Epic: return "ÉPICA";
                case SkinRarity.Legendary: return "LEGENDARIA";
                case SkinRarity.Mythic: return "MÍTICA";
                default: return "COMÚN";
            }
        }

        public static Color RarityColor(SkinRarity r)
        {
            switch (r)
            {
                case SkinRarity.Common: return new Color(0.62f, 0.65f, 0.70f);
                case SkinRarity.Uncommon: return new Color(0.20f, 0.83f, 0.60f);
                case SkinRarity.Rare: return new Color(0.35f, 0.65f, 1f);
                case SkinRarity.Epic: return new Color(0.75f, 0.38f, 0.95f);
                case SkinRarity.Legendary: return new Color(1f, 0.78f, 0.20f);
                case SkinRarity.Mythic: return new Color(1f, 0.30f, 0.28f);
                default: return new Color(0.62f, 0.65f, 0.70f);
            }
        }
    }
}
