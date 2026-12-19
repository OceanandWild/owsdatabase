using System;
using System.Collections;
using System.Collections.Generic;
using UnityEngine;
using UnityEngine.UIElements;
using WilderGambit.Core;
using WilderGambit.Services;
using WilderGambit.View;

namespace WilderGambit.UI
{
    /// <summary>
    /// PASE DE TEMPORADA — modal a pantalla completa (patrón shop2: root + backdrop + window).
    /// Usa los 4 artes de <c>Resources/UI/SeasonPass</c>:
    ///   banner (hero), label (título), bar (marco de progreso) y tier (medallón de nivel),
    /// más los slots basic/premium para las dos vías de recompensa.
    ///
    /// La pista son <see cref="TierCount"/> columnas dentro de un <c>ScrollView</c> horizontal
    /// (la temporada completa no cabe en pantalla) y <b>sin scroll vertical</b>: las dos vías siempre
    /// caben porque <see cref="FitTrack"/> mide el alto disponible y escala las cartas
    /// (ancho y alto juntos, para conservar la proporción del marco) hasta que la pila
    /// completa entra en pantalla. Cartas de 300×276 a k = 1, con holgura para piezas,
    /// variantes, skins, animaciones, fondos y tableros, que son cosas con nombre largo.
    ///
    /// Progreso acumulativo por temporada (<see cref="SeasonProgress"/>, monotónico:
    /// no se desinfla con el reseteo semanal) más el bonus de logros. Sin backend:
    /// el Gambito Real es un desbloqueo local verificado contra el servidor.
    /// </summary>
    public class SeasonPassModal : MonoBehaviour
    {
        /// <summary>
        /// Niveles de la temporada. La pista scrollea en horizontal.
        /// 30 niveles (recortada de 75 por la duración corta de la T1) + el pago
        /// en Gambits que pediste para el pase.
        /// </summary>
        public const int TierCount = SeasonProgress.TierCount;
        /// <summary>Misma cifra que usa la economía: el resultado y el pase nunca se separan.</summary>
        public const int XpPerTier = SeasonProgress.XpPerTier;

        private const string KeyPremium = "WG_SeasonPass_Premium";
        private const string KeyClaimBasic = "WG_SeasonPass_ClaimB_";
        private const string KeyClaimPremium = "WG_SeasonPass_ClaimP_";

        private VisualElement _root;
        private VisualElement _track;
        private ScrollView _trackScroll;
        private Label _levelLabel;
        private Label _xpLabel;
        private Label _seasonLabel;
        private Label _timerLabel;
        private Label _countLabel;
        private Label _premiumBadge;
        private Label _libreHint;
        private Button _btnPremium;
        private VisualElement _scrollBody;
        private VisualElement _laneLibre;
        private VisualElement _laneReal;
        private VisualElement _laneHead;

        /// <summary>Móvil en vertical: la pista pasa a ser una columna de niveles con scroll vertical.</summary>
        private bool _vertical;

        /// <summary>Firma del último repintado: evita rehacer 100 tarjetas en cada refresco.</summary>
        private int _trackStamp = int.MinValue;

        private Action _onClose;
        private Action<string, string> _onToast;
        private bool _subscribed;

        // ── Overlay de reclamación (animación al cobrar) ─────────────────
        private VisualElement _claimOverlay;
        private VisualElement _claimCard;
        private VisualElement _claimDetails;
        private VisualElement _claimSparkles;   // fila de chispas (sprites generados)
        private VisualElement _claimEmblem;     // emblema solar con latido suave
        private IVisualElementScheduledItem _claimTicker;
        private float _claimStart;
        private bool _claimAnimating;
        private string _claimToastTitle;
        private string _claimToastDetail;

        /// <summary>Escala de encaje: la tarjeta se achica en ventanas bajas sin deformar el arte.</summary>
        private float _claimFitScale = 1f;
        /// <summary>Con el puntero sobre la tarjeta la cuenta de cierre se congela (deja leer).</summary>
        private bool _claimHover;
        private bool _claimDismissRequested;

        // Proporción fija: es la de la placa ornamental (440×600).
        private const float ClaimCardWidth = 440f;
        private const float ClaimCardHeight = 600f;

        private const float ClaimInTime = 0.45f;
        private const float ClaimHoldTime = 8.0f;
        private const float ClaimOutTime = 0.38f;

        // ── Modal de compra del Gambito Real ─────────────────────────────
        //
        // El precio y el cobro no son locales: el servidor manda el precio en
        // Tides (GET) y descuenta el saldo de la cuenta Surface (POST). Aquí
        // solo se pinta, se anima la entrada y se refleja el resultado.

        private VisualElement _buyView;
        private VisualElement _buyWindow;
        private Button _btnBuyConfirm;
        private Button _btnBuyLogin;
        private TextField _buyUser;
        private TextField _buyPass;
        private Label _buyPrice;
        private Label _buyKicker;
        private Label _buyAccount;
        private Label _buyBalance;
        private Label _buyError;
        private VisualElement _buyLoginRow;

        private Coroutine _buyRoutine;
        private IVisualElementScheduledItem _buyAnimTicker;
        private IVisualElementScheduledItem _buyCloseHandle;
        private float _buyAnimStart;
        private float _buyLastSyncAt = -9999f;
        private bool _buyBusy;

        /// <summary>Precio de respaldo (si el servidor no contesta). El real lo manda el servidor.</summary>
        private const int FallbackPriceTides = 400;
        private int _buyPriceTides = FallbackPriceTides;

        private const float BuyInTime = 0.26f;

        // ── Cierre de temporada (overlay negro + cartel de la T2) ────────
        //
        // La T1 terminó el 30/11 y la T2 todavía no tiene fecha: en vez de
        // abrir una pista vacía, el pase muestra este cartel. Es un overlay
        // a sangre dentro de la misma vista, así que tapa también la compra
        // y cualquier cobro. El único control es VOLVER AL MENÚ.

        private VisualElement _closedView;
        private VisualElement _closedBackdrop;
        private VisualElement _closedEmbers;
        private VisualElement _closedSlot;
        private VisualElement _closedPoster;
        private Button _closedBack;
        private IVisualElementScheduledItem _closedTicker;
        private float _closedT;
        private float _closedScale = 1f;
        private bool _closedOpen;

        private const int ClosedMoteCount = 16;
        private const float ClosedPosterWidth = 526f;
        private const float ClosedPosterHeight = 728f;

        private readonly VisualElement[] _closedMotes = new VisualElement[ClosedMoteCount];
        private readonly Vector2[] _closedMotePos = new Vector2[ClosedMoteCount];
        private readonly float[] _closedMoteSpeed = new float[ClosedMoteCount];
        private readonly float[] _closedMotePhase = new float[ClosedMoteCount];

        // ── API de temporada ──────────────────────────────────────────────

        /// <summary>
        /// El pase está en pretemporada: se puede ver, pero todavía no arrancó.
        /// Sin XP, sin niveles y sin cobros hasta la fecha de inicio.
        /// </summary>
        public static bool IsPreSeason => SeasonCalendar.IsPreSeasonNow;

        /// <summary>
        /// Entre temporadas: la T1 terminó y la T2 todavía no tiene fecha.
        /// El pase se ve cerrado, sin XP, sin niveles y sin cobros.
        /// </summary>
        public static bool IsClosed => SeasonCalendar.IsClosedNow;

        /// <summary>Fecha en que arranca la temporada vigente.</summary>
        private static DateTime SeasonStart => SeasonCalendar.CurrentStart;

        /// <summary>XP guardado de la temporada (acumulativo, por temporada).</summary>
        public static int StoredXp => SeasonProgress.Xp;

        /// <summary>Suma XP al pase (las misiones y partidas llaman aquí).</summary>
        public static void AddXP(int amount) => SeasonProgress.AddXp(amount);

        public static bool HasPremium => PlayerPrefs.GetInt(KeyPremium, 0) == 1;

        /// <summary>XP total de la temporada (partidas + logros). En pretemporada es 0.</summary>
        public static int EffectiveXp => SeasonProgress.EffectiveXp;

        public static int LevelFor(int xp) => Mathf.Clamp(xp / XpPerTier, 0, TierCount);

        /// <summary>Claves de cobro por temporada: al rotar, todo arranca sin cobrar.</summary>
        private static string ClaimKey(string prefix, int tier) =>
            prefix + SeasonCalendar.CurrentId + "_" + tier;

        private static bool IsBasicClaimed(int tier) => PlayerPrefs.GetInt(ClaimKey(KeyClaimBasic, tier), 0) == 1;
        private static bool IsPremiumClaimed(int tier) => PlayerPrefs.GetInt(ClaimKey(KeyClaimPremium, tier), 0) == 1;

        private static void SetClaimed(int tier, bool premium)
        {
            PlayerPrefs.SetInt(ClaimKey(premium ? KeyClaimPremium : KeyClaimBasic, tier), 1);
            PlayerPrefs.Save();
        }

        // ── Recompensas (tabla local de temporada demo) ──────────────────

        /// <summary>
        /// Qué entrega el nivel. Todo lo que no sea <see cref="Gambits"/> o
        /// <see cref="Reroll"/> desbloquea de verdad el catálogo del juego:
        /// nada de etiquetas cosméticas que solo pagan moneda.
        /// </summary>
        private enum RewardKind
        {
            /// <summary>Gambits (moneda-corona).</summary>
            Gambits,
            /// <summary>Un cambio de misión diaria (1 gratis al día).</summary>
            Reroll,
            /// <summary>Skin de pieza (<see cref="PieceSkinManager.OwnSkin"/>).</summary>
            Skin,
            /// <summary>Variante de pieza (<see cref="PieceLoadoutManager"/>).</summary>
            Variant,
            /// <summary>Animación de efecto (Own sin equipar).</summary>
            Animation,
            /// <summary>Fondo del menú (<see cref="BackdropManager.Unlock"/>).</summary>
            Backdrop,
            /// <summary>Tablero (<see cref="BoardBackgroundManager.Unlock"/>).</summary>
            Board,
        }

        private struct Reward
        {
            public RewardKind kind;
            public string icon;
            public string name;
            public int gambits;
            /// <summary>Id de skin, variante o animación.</summary>
            public string refId;
            /// <summary>Índice de catálogo: skin, fondo o tablero.</summary>
            public int index;
        }

        private static Reward Gambits(int amount) => new Reward
        {
            kind = RewardKind.Gambits, icon = "♔", name = "Gambits",
            gambits = amount, index = -1,
        };

        private static Reward Reroll() => new Reward
        {
            kind = RewardKind.Reroll, icon = "🎲", name = "Cambio de misión", index = -1,
        };

        /// <summary>Skin por id del catálogo: nombre, icono e índice los pone el catálogo.</summary>
        private static Reward Skin(string skinId)
        {
            int index = PieceSkinManager.GetIndexById(skinId);
            string icon = index >= 0 ? PieceSkinManager.GetSkinIcon(index) : "✨";
            string name = index >= 0 ? PieceSkinManager.GetSkinName(index) : skinId;
            return new Reward
            {
                kind = RewardKind.Skin, icon = icon, name = name,
                refId = skinId, index = index,
            };
        }

        private static Reward Variant(string refId, string icon, string name) => new Reward
        {
            kind = RewardKind.Variant, icon = icon, name = name, refId = refId, index = -1,
        };

        private static Reward Animation(string refId, string icon, string name) => new Reward
        {
            kind = RewardKind.Animation, icon = icon, name = name, refId = refId, index = -1,
        };

        private static Reward Backdrop(int index) => new Reward
        {
            kind = RewardKind.Backdrop, icon = "🖼️",
            name = BackdropManager.GetDisplayName(index), index = index,
        };

        private static Reward Board(int index) => new Reward
        {
            kind = RewardKind.Board, icon = "♟️",
            name = BoardBackgroundManager.GetDisplayName(index), index = index,
        };

        // ── T1 «El Rey Ígneo» · Vía libre: moneda y los desbloqueos de entrada ──

        private static readonly Reward[] BasicRewardsS1 =
        {
            Gambits(50), Gambits(60), Reroll(), Gambits(20), Gambits(80),
            Skin("skin_pawn_golden"), Gambits(100), Reroll(), Gambits(120), Backdrop(2),
            Gambits(25), Gambits(150), Gambits(170), Reroll(), Gambits(190),
            Skin("skin_pawn_sprout"), Gambits(220), Gambits(30), Gambits(250), Backdrop(3),
            Gambits(280), Reroll(), Gambits(310), Gambits(30), Gambits(340),
            Reroll(), Gambits(380), Board(2), Gambits(420), Skin("skin_king_igneous"),
        };

        // ── T1 «El Rey Ígneo» · Vía real: catálogo premium. Sin Tides: el pase se cobra y paga ─
        //    solo con moneda y desbloqueos del juego.

        private static readonly Reward[] PremiumRewardsS1 =
        {
            Gambits(100), Reroll(), Skin("skin_bishop_frost"), Gambits(50), Variant("lancer", "⚔️", "Peón Lancero"),
            Gambits(200), Skin("skin_necro_pulse"), Gambits(60), Skin("skin_rook_abyss"), Animation(DefeatFx.AnimId, "🔥", "Ceniza al Viento"),
            Reroll(), Variant("rider", "🐎", "Dama Jinete"), Skin("skin_knight_obsidian"), Gambits(300), Backdrop(4),
            Skin("skin_king_solar"), Gambits(75), Animation(DoubleCheckFx.AnimId, "⚔️", "Doble Filo"), Skin("skin_queen_shadow"), Board(3),
            Variant("necromancer", "💀", "Alfil Nigromante"), Skin("skin_knight_storm"), Backdrop(5), Animation(ForkCometFx.AnimId, "☄️", "Cometa Ígnea"), Board(5),
            Skin("skin_rook_crimson"), Skin("skin_necro_lunar"), Animation(BrilliantFx.AnimId, "💫", "Destello Táctico"), Gambits(800), Variant("fragua", "🔥", "Torre Fragua"),
        };

        // ── T2 «Choque de Mitologías» (01/01/2027 → 01/02/2027) ──────────────
        // Seis skins griegas y seis nórdicas (arte Flow en Resources/Skins),
        // sin repetir lo que ya dio la T1: fondos 6-9 y tableros 4/6/7/8/9.

        private static readonly Reward[] BasicRewardsS2 =
        {
            Gambits(50), Gambits(60), Reroll(), Gambits(20), Gambits(80),
            Skin("skin_pawn_hoplite"), Gambits(100), Reroll(), Gambits(120), Backdrop(6),
            Gambits(25), Gambits(150), Gambits(170), Reroll(), Gambits(190),
            Skin("skin_bishop_apollo"), Gambits(220), Gambits(30), Gambits(250), Backdrop(9),
            Gambits(280), Reroll(), Gambits(310), Skin("skin_rook_bifrost"), Board(8),
            Gambits(340), Reroll(), Gambits(380), Gambits(420), Skin("skin_king_zeus"),
        };

        private static readonly Reward[] PremiumRewardsS2 =
        {
            Gambits(100), Reroll(), Skin("skin_pawn_draugr"), Gambits(50), Skin("skin_knight_pegasus"),
            Gambits(200), Skin("skin_bishop_odin"), Gambits(60), Skin("skin_rook_parthenon"), Board(4),
            Reroll(), Skin("skin_knight_valkyrie"), Gambits(300), Skin("skin_queen_athena"), Backdrop(7),
            Skin("skin_queen_freyja"), Gambits(75), Board(6), Gambits(340), Backdrop(8),
            Gambits(360), Board(7), Gambits(420), Reroll(), Board(9),
            Gambits(550), Reroll(), Gambits(700), Gambits(800), Skin("skin_king_thor"),
        };
        

        /// <summary>Recompensa de un nivel. Nunca falla: si la tabla es corta, cicla.</summary>
        /// <summary>
        /// Tabla vigente: la T1 hasta el 30/11/2026; desde la T2 (01/01/2027)
        /// mandan las tablas de «Choque de Mitologías». Las temporadas
        /// siguientes reutilizan la T2 hasta que tengan tabla propia.
        /// </summary>
        private static Reward RewardAt(int tier, bool premium)
        {
            bool season2 = SeasonCalendar.CurrentId != "S1";
            Reward[] table = premium
                ? (season2 ? PremiumRewardsS2 : PremiumRewardsS1)
                : (season2 ? BasicRewardsS2 : BasicRewardsS1);
            if (table == null || table.Length == 0) return Gambits(0);
            return table[(tier - 1) % table.Length];
        }

        /// <summary>Texto de la línea de valor: cifra o rareza/categoría del objeto.</summary>
        private static string TagFor(Reward r)
        {
            switch (r.kind)
            {
                case RewardKind.Gambits: return $"{r.gambits:N0}";
                case RewardKind.Reroll: return "1 AL DÍA";
                case RewardKind.Skin:
                    return r.index >= 0 ? RarityLabel(PieceSkinManager.GetSkinRarity(r.index)) : "PIEZA";
                case RewardKind.Variant: return "VARIANTE";
                case RewardKind.Animation: return "ANIMACIÓN";
                case RewardKind.Backdrop: return "FONDO";
                case RewardKind.Board: return "TABLERO";
                default: return "";
            }
        }

        private static string RarityLabel(SkinRarity rarity)
        {
            switch (rarity)
            {
                case SkinRarity.Common: return "COMÚN";
                case SkinRarity.Uncommon: return "POCO COMÚN";
                case SkinRarity.Rare: return "RARA";
                case SkinRarity.Epic: return "ÉPICA";
                case SkinRarity.Legendary: return "LEGENDARIA";
                case SkinRarity.Mythic: return "MÍTICA";
                default: return "PIEZA";
            }
        }

        /// <summary>
        /// Clase interior de jerarquía para el nombre premium (rework visual).
        /// No toca el contenedor: solo tiñe el <c>Label</c> del nombre.
        /// </summary>
        private static string NameClassFor(Reward r)
        {
            switch (r.kind)
            {
                case RewardKind.Gambits: return "season-name-gambits";
                case RewardKind.Reroll: return "season-name-reroll";
                case RewardKind.Variant: return "season-name-variant";
                case RewardKind.Animation: return "season-name-animation";
                case RewardKind.Backdrop:
                case RewardKind.Board: return "season-name-deco";
                case RewardKind.Skin:
                    if (r.index < 0) return "season-name-deco";
                    switch (PieceSkinManager.GetSkinRarity(r.index))
                    {
                        case SkinRarity.Common: return "season-rarity-common";
                        case SkinRarity.Uncommon: return "season-rarity-uncommon";
                        case SkinRarity.Rare: return "season-rarity-rare";
                        case SkinRarity.Epic: return "season-rarity-epic";
                        case SkinRarity.Legendary: return "season-rarity-legendary";
                        case SkinRarity.Mythic: return "season-rarity-mythic";
                        default: return "season-name-deco";
                    }
                default: return "season-name-deco";
            }
        }

        // ── Arte de la tarjeta ────────────────────────────────────────────

        // Las texturas de catálogo no se cachean en sus managers, así que la
        // pista las pediría 2 veces por nivel en cada repintado: se cachean aquí.
        private static readonly Dictionary<string, Sprite> ArtCache = new Dictionary<string, Sprite>();

        // Con "Fast Play Mode" (sin recarga de dominio) los estáticos sobreviven
        // entre Plays; ver el mismo aviso en PieceSkinManager.
        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        private static void ResetArtCache() => ArtCache.Clear();

        /// <summary>
        /// Rutas de arte (en StreamingAssets/Pieces) de cada variante del pase.
        /// Clave = refId de la recompensa; valor = rutas en orden de preferencia.
        /// Política visual del pase: SIEMPRE la versión blanca primero (solo visual;
        /// el desbloqueo funcional sirve para blancas y negras). Si la blanca falta,
        /// se cae a la negra blindado (se asimila como blanca, sin romper la tarjeta).
        /// </summary>
        private static readonly Dictionary<string, string[]> PieceVariantArtPaths =
            new Dictionary<string, string[]>
            {
                { "fragua",      new[] { "White/FraguaRook",        "Black/FraguaRook" } },
                { "necromancer", new[] { "White/NecromancerBishop", "Black/NecromancerBishop" } },
                { "lancer",      new[] { "White/LancerPawn",        "Black/LancerPawn" } },
                { "rider",       new[] { "White/RiderQueen",        "Black/RiderQueen" } },
            };

        private static Sprite Wrap(Texture2D tex)
        {
            if (tex == null) return null;
            var sprite = Sprite.Create(tex, new Rect(0, 0, tex.width, tex.height),
                new Vector2(0.5f, 0.5f), 100f);
            sprite.name = "season-reward-art";
            return sprite;
        }

        /// <summary>
        /// Miniatura del objeto regalado, o <c>null</c> si su categoría no trae
        /// arte (Gambits, reroll…). La tarjeta cae al emoji en ese caso.
        /// Política visual del pase: skins y variantes SIEMPRE se presencian con su
        /// versión blanca (solo visual; el cobro funcional desbloquea la pieza para
        /// blancas y negras). Si una variante o skin no trae versión blanca/negras
        /// separadas, se blinda: se asimila el arte disponible como versión blanca.
        /// </summary>
        private static Sprite ArtFor(Reward r)
        {
            // v1 blanca: invalida la caché anterior (que priorizaba la negra).
            string key = $"W1|{r.kind}|{r.refId}|{r.index}";
            if (ArtCache.TryGetValue(key, out Sprite cached)) return cached;

            Sprite art = null;
            try
            {
                switch (r.kind)
                {
                    case RewardKind.Gambits:
                        // La moneda-corona es el arte (el monto va sin emoji).
                        art = GambitIcon.Sprite;
                        break;
                    case RewardKind.Reroll:
                        // El dado dorado es el arte (solo visual; el cobro no cambia).
                        art = RerollIcon.Sprite;
                        break;
                    case RewardKind.Skin:
                        if (r.index >= 0) art = ArtForSkinWhite(r.index);
                        break;
                    case RewardKind.Backdrop:
                        art = Wrap(BackdropManager.LoadThumbnailForIndex(r.index));
                        break;
                    case RewardKind.Board:
                        art = Wrap(BoardBackgroundManager.LoadThumbnailForIndex(r.index));
                        break;
                    case RewardKind.Animation:
                        if (r.refId == DefeatFx.AnimId) art = DefeatFx.GetArtSprite();
                        else if (r.refId == DoubleCheckFx.AnimId) art = DoubleCheckFx.GetArtSprite();
                        else if (r.refId == BrilliantFx.AnimId) art = BrilliantFx.GetArtSprite();
                        else if (r.refId == ForkCometFx.AnimId) art = ForkCometFx.GetArtSprite();
                        break;
                    case RewardKind.Variant:
                        // Arte directo de la pieza, para las 4 variantes del pase.
                        // Versión blanca primero (solo visual); caída blindada a la
                        // negra si la blanca falta. Los archivos viven en
                        // StreamingAssets (fuente única editor/build). Si faltaran
                        // igual, la tarjeta sigue usando el emoji de respaldo.
                        if (PieceVariantArtPaths.TryGetValue(r.refId, out string[] variantPaths))
                        {
                            foreach (string variantPath in variantPaths)
                            {
                                art = LoadVariantArt(variantPath);
                                if (art != null) break;
                            }
                        }
                        else if (!string.IsNullOrEmpty(r.refId))
                        {
                            // Variante futura sin entrada: intento genérico blanco→negro.
                            art = LoadVariantArt("White/" + r.refId)
                                ?? LoadVariantArt("Black/" + r.refId);
                        }
                        break;
                }
            }
            catch (Exception e)
            {
                Debug.LogWarning($"[SeasonPassModal] Sin arte para «{r.name}»: {e.Message}");
            }

            ArtCache[key] = art;
            return art;
        }

        /// <summary>
        /// Arte blanco de una skin para el pase (solo visual).
        /// 1) Si existe arte sufijado blanco (<c>id_white</c>), se usa ese.
        /// 2) Si no, se asimila el thumbnail del catálogo como versión blanca.
        /// 3) Blindaje final: pieza base blanca del tipo de la skin, o null (emoji).
        /// El desbloqueo funcional (<see cref="TryGrant"/>) no pasa por aquí:
        /// la skin sirve igual para piezas blancas y negras en partida.
        /// </summary>
        private static Sprite ArtForSkinWhite(int skinIndex)
        {
            string skinId = PieceSkinManager.GetSkinId(skinIndex);
            if (!string.IsNullOrEmpty(skinId))
            {
                Sprite white = TryLoadWhiteSuffixedSkin(skinId);
                if (white != null) return white;
            }

            Sprite catalog = null;
            try { catalog = Wrap(PieceSkinManager.GetSkinThumbnail(skinIndex)); }
            catch { catalog = null; }
            if (catalog != null) return catalog;

            // Blindaje: sin thumbnail, mostrar la pieza base blanca del tipo.
            try
            {
                string baseName = SkinBasePieceName(PieceSkinManager.GetSkinPieceType(skinIndex));
                if (!string.IsNullOrEmpty(baseName))
                {
                    Sprite fallback = LoadVariantArt("White/" + baseName);
                    if (fallback != null) return fallback;
                }
            }
            catch { /* el emoji de respaldo cubre */ }
            return null;
        }

        /// <summary>
        /// Busca arte blanco sufijado de skin (<c>Skins/id_white</c>, disco + Resources).
        /// Devuelve null si no existe: el llamador asimila el thumbnail base como blanco.
        /// </summary>
        private static Sprite TryLoadWhiteSuffixedSkin(string skinId)
        {
            string[] suffixes = { "_white", "_White", "-white", "-White", "(White)", "_blanca" };
            foreach (string suffix in suffixes)
            {
                string name = skinId + suffix;
                try
                {
                    string disk = System.IO.Path.Combine(Application.dataPath, "Resources/Skins", name + ".png");
                    if (System.IO.File.Exists(disk))
                    {
                        byte[] bytes = System.IO.File.ReadAllBytes(disk);
                        var tex = new Texture2D(2, 2, TextureFormat.RGBA32, false);
                        if (tex.LoadImage(bytes)) return Wrap(tex);
                    }
                }
                catch { /* probar siguiente variante */ }
                try
                {
                    Texture2D tex = Resources.Load<Texture2D>("Skins/" + name);
                    if (tex != null) return Wrap(tex);
                    Sprite spr = Resources.Load<Sprite>("Skins/" + name);
                    if (spr != null && spr.texture != null) return Wrap(spr.texture);
                }
                catch { /* probar siguiente variante */ }
            }
            return null;
        }

        /// <summary>Nombre del PNG base blanco para el tipo de pieza de una skin.</summary>
        private static string SkinBasePieceName(PieceType type)
        {
            switch (type)
            {
                case PieceType.Pawn: return "Pawn";
                case PieceType.Knight: return "Knight";
                case PieceType.Bishop: return "Bishop";
                case PieceType.Rook: return "Rook";
                case PieceType.Queen: return "Queen";
                case PieceType.King: return "King";
                case PieceType.NecromancerBishop: return "NecromancerBishop";
                default: return null;
            }
        }

        /// <summary>
        /// Carga el arte de una variante desde Textures/Pieces en tiempo de ejecución
        /// (mismas rutas que BoardView; el importer de Unity no hace falta porque se
        /// lee el PNG a disco). Devuelve null si el archivo no existe.
        /// </summary>
        private static Sprite LoadVariantArt(string relativePath)
        {
            // Fuente unica: StreamingAssets (funciona igual en Editor y build).
            // Las rutas de proyecto solo existen en el Editor y quedan como fallback.
            string path = System.IO.Path.Combine(Application.streamingAssetsPath, "Pieces", relativePath + ".png");
            if (!System.IO.File.Exists(path))
                path = System.IO.Path.Combine(Application.dataPath, "_Project", "Textures", "Pieces", relativePath + ".png");
            if (!System.IO.File.Exists(path))
                path = System.IO.Path.Combine(Application.dataPath, "Resources", "Pieces", relativePath + ".png");
            if (!System.IO.File.Exists(path)) return null;

            byte[] bytes = System.IO.File.ReadAllBytes(path);
            var tex = new Texture2D(2, 2, TextureFormat.RGBA32, false);
            if (!tex.LoadImage(bytes)) return null;
            return Wrap(tex);
        }

        // ── Ciclo de vida ───────────────────────────────────────────────

        /// <summary>Se llama una vez desde MainMenuController tras cargar el UXML.</summary>
        public void Initialize(VisualElement root, Action onClose, Action<string, string> onToast = null)
        {
            _root = root;
            _onClose = onClose;
            _onToast = onToast;
            if (_root == null) return;

            _track = _root.Q<VisualElement>("season-track");
            _trackScroll = _root.Q<ScrollView>("season-track-scroll");
            _levelLabel = _root.Q<Label>("season-level-label");
            _xpLabel = _root.Q<Label>("season-xp-label");
            _seasonLabel = _root.Q<Label>("season-season-label");
            _timerLabel = _root.Q<Label>("season-timer-label");
            _countLabel = _root.Q<Label>("season-count-label");
            _premiumBadge = _root.Q<Label>("season-premium-badge");
            _libreHint = _root.Q<Label>("season-libre-hint");
            _btnPremium = _root.Q<Button>("btn-season-premium");
            _scrollBody = _root.Q<VisualElement>("season-scroll");
            _laneLibre = _root.Q<VisualElement>("season-lane-libre");
            _laneReal = _root.Q<VisualElement>("season-lane-real");

            // Modal de compra (Gambito Libre vs Gambito Real)
            _buyView = _root.Q<VisualElement>("season-buy-view");
            _buyWindow = _root.Q<VisualElement>("season-buy-window");
            _btnBuyConfirm = _root.Q<Button>("btn-season-buy-confirm");
            _btnBuyLogin = _root.Q<Button>("btn-season-buy-login");
            _buyUser = _root.Q<TextField>("season-buy-username");
            _buyPass = _root.Q<TextField>("season-buy-password");
            _buyPrice = _root.Q<Label>("season-buy-price");
            _buyKicker = _root.Q<Label>("season-buy-kicker");
            _buyAccount = _root.Q<Label>("season-buy-account-label");
            _buyBalance = _root.Q<Label>("season-buy-balance");
            _buyError = _root.Q<Label>("season-buy-error");
            _buyLoginRow = _root.Q<VisualElement>("season-buy-login");

            // Cierre de temporada (overlay + cartel de la T2)
            _closedView = _root.Q<VisualElement>("season-closed-view");
            _closedBackdrop = _root.Q<VisualElement>("season-closed-backdrop");
            _closedEmbers = _root.Q<VisualElement>("season-closed-embers");
            _closedSlot = _root.Q<VisualElement>("season-closed-slot");
            _closedPoster = _root.Q<VisualElement>("season-closed-poster");
            _closedBack = _root.Q<Button>("btn-close-season-closed");
            _closedBack?.RegisterCallback<ClickEvent>(_ => Close());
            BuildClosedMotes();
            SeasonPassSprites.Apply(_closedBackdrop, SeasonPassSprites.Season2Backdrop);
            SeasonPassSprites.Apply(_closedPoster, SeasonPassSprites.Season2Poster);
            if (_closedView != null)
                _closedView.RegisterCallback<GeometryChangedEvent>(_ =>
                {
                    if (_closedOpen) LayoutClosed();
                });

            _root.Q<Button>("btn-season-buy-close")?.RegisterCallback<ClickEvent>(_ => CloseBuyView());
            _btnBuyConfirm?.RegisterCallback<ClickEvent>(_ => OnBuyConfirm());
            _btnBuyLogin?.RegisterCallback<ClickEvent>(_ => OnBuyLogin());
            if (_buyPass != null)
            {
                _buyPass.isPasswordField = true;
                _buyPass.maskChar = '•';
            }
            _buyUser?.RegisterCallback<KeyDownEvent>(OnBuyFieldKey);
            _buyPass?.RegisterCallback<KeyDownEvent>(OnBuyFieldKey);
            SetBuyError("");

            _root.Q<Button>("btn-close-season")?.RegisterCallback<ClickEvent>(_ => Close());
            _root.Q<Button>("btn-close-season-foot")?.RegisterCallback<ClickEvent>(_ => Close());
            _btnPremium?.RegisterCallback<ClickEvent>(_ => OnPremiumClicked());

            // Flechas de la pista: la temporada no se recorre entera solo con la rueda.
            _root.Q<Button>("btn-season-track-prev")?.RegisterCallback<ClickEvent>(_ => ScrollTrack(-1f));
            _root.Q<Button>("btn-season-track-next")?.RegisterCallback<ClickEvent>(_ => ScrollTrack(1f));

            // Sin scroll vertical: la pista se escala al alto disponible.
            // El centrado pendiente se aplica aquí (con el layout ya resuelto).
            if (_trackScroll != null)
                _trackScroll.RegisterCallback<GeometryChangedEvent>(_ =>
                {
                    if (SyncOrientation()) Refresh();
                    FitTrack();
                    ApplyPendingTrackScroll();
                });

            // Respaldo por código: si el USS por URL no resolvió, se aplica el sprite.
            SeasonPassSprites.Apply(_root.Q("season-hero"), SeasonPassSprites.Banner);
            SeasonPassSprites.Apply(_root.Q("season-title-art"), SeasonPassSprites.Label);
        }

        public void OnOpened()
        {
            if (!_subscribed)
            {
                GambitProgress.OnChanged += Refresh;
                _subscribed = true;
            }
            Refresh();

            // Temporada cerrada: el cartel ya tapa la pista y no hay nada que
            // centrar ni sincronizar con el servidor.
            if (IsClosed) return;

            ScrollToCurrentLevel();

            // El servidor es quien sabe si el Gambito Real ya es tuyo: al abrir
            // se refresca propiedad y precio (si hay sesión y no se acaba de pedir).
            TrySyncSeasonPass();
        }

        public void OnClosed()
        {
            CloseBuyView(false);
            if (_claimAnimating) FinishClaimOverlay();
            _closedOpen = false;
            _closedTicker?.Pause();
            if (!_subscribed) return;
            GambitProgress.OnChanged -= Refresh;
            _subscribed = false;
        }

        private void OnDestroy()
        {
            CloseBuyView(false);
            if (_claimAnimating) FinishClaimOverlay();
            _closedOpen = false;
            _closedTicker?.Pause();
            if (_subscribed)
            {
                GambitProgress.OnChanged -= Refresh;
                _subscribed = false;
            }
        }

        private void Close()
        {
            WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
            _onClose?.Invoke();
        }

        // ── Orientación (móvil en vertical) ──────────────────────────────

        private bool IsPortraitLayout()
        {
            for (VisualElement e = _root; e != null; e = e.parent)
                if (e.ClassListContains(UiResponsive.PortraitClass)) return true;
            return false;
        }

        /// <summary>
        /// En móvil vertical la pista deja de ser una fila de columnas y pasa a ser
        /// una columna de niveles (carta libre · medallón · carta real) con scroll
        /// vertical. Devuelve true si cambió el modo (hay que repintar la pista).
        /// </summary>
        private bool SyncOrientation()
        {
            if (_trackScroll == null) return false;
            bool vertical = IsPortraitLayout();
            if (vertical == _vertical) return false;
            _vertical = vertical;

            _trackScroll.mode = vertical ? ScrollViewMode.Vertical : ScrollViewMode.Horizontal;
            _trackScroll.verticalScrollerVisibility = vertical ? ScrollerVisibility.Auto : ScrollerVisibility.Hidden;
            _trackScroll.horizontalScrollerVisibility = vertical ? ScrollerVisibility.Hidden : ScrollerVisibility.Auto;

            ArrangeLanes(vertical);
            _trackStamp = int.MinValue;
            _trackScale = 0f;
            _trackScrollPending = true;
            return true;
        }

        /// <summary>
        /// Horizontal: banner libre arriba y real abajo, envolviendo la pista.
        /// Vertical: los dos banners juntos arriba, cada uno sobre su columna de cartas.
        /// </summary>
        private void ArrangeLanes(bool vertical)
        {
            if (_laneLibre == null || _laneReal == null || _scrollBody == null) return;

            if (vertical)
            {
                if (_laneHead == null)
                {
                    _laneHead = new VisualElement();
                    _laneHead.AddToClassList("season-lane-head");
                    _laneHead.pickingMode = PickingMode.Ignore;
                }
                _laneHead.Add(_laneLibre);
                _laneHead.Add(_laneReal);
                _scrollBody.Insert(0, _laneHead);
            }
            else
            {
                _laneHead?.RemoveFromHierarchy();
                _laneLibre.style.width = StyleKeyword.Null;
                _laneReal.style.width = StyleKeyword.Null;
                _scrollBody.Insert(0, _laneLibre);
                _scrollBody.Add(_laneReal);
            }
        }

        // ── Pintado ─────────────────────────────────────────────────────

        public void Refresh()
        {
            if (_root == null) return;

            // Cierre entre temporadas: el cartel tapa todo. No se pinta la
            // pista (ni se toca el scroll) hasta que la T2 tenga fecha.
            if (RefreshClosedState()) return;

            SyncOrientation();

            int xp = EffectiveXp;
            int level = LevelFor(xp);
            bool premium = HasPremium;

            if (_seasonLabel != null) _seasonLabel.text = SeasonCalendar.CurrentTitle;
            if (_buyKicker != null)
            {
                string title = SeasonCalendar.CurrentTitle;
                int sep = title.IndexOf('·');
                _buyKicker.text = sep >= 0 ? "PASE DE TEMPORADA · " + title.Substring(sep + 1).Trim() : title;
            }
            if (_timerLabel != null)
            {
                try { _timerLabel.text = SeasonCalendar.TimeTextNow.ToUpperInvariant(); }
                catch { _timerLabel.text = "JUEGA MISIONES Y PARTIDAS PARA GANAR XP"; }
            }
            if (_levelLabel != null) _levelLabel.text = $"NIVEL {level}";
            if (_xpLabel != null) _xpLabel.text = $"{xp:N0} / {TierCount * XpPerTier:N0} XP";
            if (_countLabel != null) _countLabel.text = $"{level} / {TierCount} NIVELES";
            if (_libreHint != null)
                _libreHint.text = IsPreSeason
                    ? $"PRE-TEMPORADA · EL XP Y LOS COBROS ABREN EL {SeasonStart:dd/MM}"
                    : $"{TierCount} NIVELES · {XpPerTier} XP CADA UNO · EL XP VIENE DE JUGAR";

            if (_premiumBadge != null)
            {
                _premiumBadge.text = premium ? "◆ GAMBITO REAL" : "◇ GAMBITO LIBRE";
                _premiumBadge.EnableInClassList("season-premium-on", premium);
            }

            if (_btnPremium != null)
            {
                // El precio es el del servidor (o el de respaldo si aún no contestó).
                _btnPremium.text = premium
                    ? "✓ GAMBITO REAL ACTIVO"
                    : $"DESBLOQUEAR GAMBITO REAL · 💧 {_buyPriceTides:N0} TIDES";
                _btnPremium.SetEnabled(!premium);
            }

            BuildTrack(level, premium);
        }

        // ── Cierre de temporada ─────────────────────────────────────────

        /// <summary>
        /// Muestra u oculta el cartel de cierre. Devuelve true si el pase está
        /// cerrado: en ese caso no hay pista que pintar debajo.
        /// </summary>
        private bool RefreshClosedState()
        {
            if (_closedView == null) return false;

            bool closed = IsClosed;
            _closedView.EnableInClassList("hidden", !closed);

            if (!closed)
            {
                _closedOpen = false;
                _closedTicker?.Pause();
                return false;
            }

            if (!_closedOpen)
            {
                _closedOpen = true;
                _closedT = 0f;
                _closedTicker?.Resume();
                LayoutClosed();
                _closedView.schedule.Execute(LayoutClosed).StartingIn(40);
            }
            return true;
        }

        /// <summary>Brasas mínimas que suben detrás del cartel.</summary>
        private void BuildClosedMotes()
        {
            if (_closedEmbers == null) return;

            for (int i = 0; i < ClosedMoteCount; i++)
            {
                var mote = new VisualElement { pickingMode = PickingMode.Ignore };
                mote.AddToClassList("season-closed-mote");

                float size = UnityEngine.Random.Range(2f, 4.5f);
                mote.style.width = size;
                mote.style.height = size;
                mote.style.borderTopLeftRadius = size * 0.5f;
                mote.style.borderTopRightRadius = size * 0.5f;
                mote.style.borderBottomLeftRadius = size * 0.5f;
                mote.style.borderBottomRightRadius = size * 0.5f;

                _closedMotePos[i] = new Vector2(
                    UnityEngine.Random.Range(4f, 96f),
                    UnityEngine.Random.Range(8f, 102f));
                _closedMoteSpeed[i] = UnityEngine.Random.Range(0.25f, 0.9f);
                _closedMotePhase[i] = UnityEngine.Random.Range(0f, Mathf.PI * 2f);

                mote.style.left = Length.Percent(_closedMotePos[i].x);
                mote.style.top = Length.Percent(_closedMotePos[i].y);
                mote.style.opacity = 0f;

                _closedEmbers.Add(mote);
                _closedMotes[i] = mote;
            }

            _closedTicker = _closedView.schedule.Execute(ClosedTick).Every(40);
            _closedTicker.Pause();
        }

        /// <summary>
        /// Encaja el cartel entero (arte + textos) en la pantalla. Se escala
        /// desde la esquina y el hueco de layout se achica a la par, así que
        /// ni el cartel ni el botón se salen en ventanas bajas.
        /// </summary>
        private void LayoutClosed()
        {
            if (_closedView == null || _closedSlot == null || _closedPoster == null) return;

            float w = _closedView.resolvedStyle.width;
            float h = _closedView.resolvedStyle.height;
            if (w <= 1f || h <= 1f) return;

            const float buttonHeight = 54f;
            const float gap = 18f;
            const float margin = 30f;

            float byHeight = (h - buttonHeight - gap - margin * 2f) / ClosedPosterHeight;
            float byWidth = (w - margin * 2f) / ClosedPosterWidth;
            _closedScale = Mathf.Clamp(Mathf.Min(byHeight, byWidth), 0.52f, 1f);

            _closedSlot.style.width = ClosedPosterWidth * _closedScale;
            _closedSlot.style.height = ClosedPosterHeight * _closedScale;
            _closedPoster.style.scale = new Scale(new Vector2(_closedScale, _closedScale));
        }

        /// <summary>Respiración del cartel y brasas subiendo.</summary>
        private void ClosedTick()
        {
            if (!_closedOpen) return;
            _closedT += 0.04f;

            if (_closedPoster != null)
            {
                float pulse = _closedScale * (1f + 0.003f * Mathf.Sin(_closedT * 1.35f));
                _closedPoster.style.scale = new Scale(new Vector2(pulse, pulse));
            }

            for (int i = 0; i < _closedMotes.Length; i++)
            {
                var mote = _closedMotes[i];
                if (mote == null) continue;

                _closedMotePos[i].y -= _closedMoteSpeed[i] * 0.12f;
                if (_closedMotePos[i].y < -2f) _closedMotePos[i].y = 102f;

                float drift = Mathf.Sin(_closedT * 0.6f + _closedMotePhase[i]) * 0.5f;
                mote.style.left = Length.Percent(_closedMotePos[i].x + drift);
                mote.style.top = Length.Percent(_closedMotePos[i].y);
                mote.style.opacity = 0.18f + 0.42f * (0.5f + 0.5f * Mathf.Sin(_closedT * 1.4f + _closedMotePhase[i]));
            }
        }

        /// <summary>
        /// Firma de todo lo que afecta al aspecto de la pista. Si no cambia, no se
        /// repinta: con 30 niveles son 60 tarjetas y rehacerlas en cada
        /// <see cref="GambitProgress.OnChanged"/> además tiraría el scroll de lado.
        /// </summary>
        private int TrackStamp(int level, bool premium)
        {
            int hash = 17;
            hash = hash * 31 + SeasonCalendar.CurrentId.GetHashCode();
            hash = hash * 31 + level;
            hash = hash * 31 + (premium ? 1 : 0);
            for (int i = 1; i <= TierCount; i++)
            {
                hash = hash * 31 + (IsBasicClaimed(i) ? 1 : 0);
                hash = hash * 31 + (IsPremiumClaimed(i) ? 1 : 0);
            }
            return hash;
        }

        private void BuildTrack(int level, bool premium)
        {
            if (_track == null) return;

            int stamp = TrackStamp(level, premium);
            if (stamp == _trackStamp) return;
            _trackStamp = stamp;

            _track.Clear();
            // Las tarjetas nuevas nacen con las medidas del USS (k = 1):
            // hay que volver a aplicar la escala vigente al terminar.
            _trackScale = 0f;

            // Línea temporal: las columnas van pegadas para que la barra
            // sea continua pasando por todos los medallones.
            for (int i = 1; i <= TierCount; i++)
            {
                bool unlocked = level >= i;
                _track.Add(BuildTier(i, unlocked, premium, level));
            }

            FitTrack();
        }

        /// <summary>Centra la pista en el nivel actual (al abrir el pase).</summary>
        ///
        /// No se usa <c>ScrollView.ScrollTo</c>: si el panel está sucio cuando se
        /// llama (y lo está: las animaciones del menú marcan estilos en cada frame),
        /// Unity deja un <i>scroll diferido</i> que se repite mientras siga sucio y
        /// re-aplica el offset cada frame para mantener visible el nivel actual.
        /// El resultado es que la pista no puede moverse más allá de ese nivel
        /// (ni siquiera arrastrando el pulgar: se resetea el offset y la velocidad).
        /// Se fija el valor del Scroller a mano, igual que hace el resto de la
        /// navegación (flechas, rueda, arrastre).
        private void ScrollToCurrentLevel()
        {
            _trackScrollPending = _track != null && _trackScroll != null;
            if (!_trackScrollPending) return;
            _track.schedule.Execute(ApplyPendingTrackScroll).StartingIn(60);
        }

        /// <summary>
        /// Aplica el centrado pendiente. Solo cuando el layout ya está resuelto
        /// (pista escalada y columnas medidas); si no, vuelve a intentarlo en el
        /// siguiente <c>GeometryChangedEvent</c> del ScrollView.
        /// </summary>
        private void ApplyPendingTrackScroll()
        {
            if (!_trackScrollPending || _track == null || _trackScroll == null) return;
            if (_trackScale <= 0f) return;

            var scroller = _vertical ? _trackScroll.verticalScroller : _trackScroll.horizontalScroller;
            var viewport = _trackScroll.contentViewport;
            if (scroller == null || viewport == null) return;

            int level = Mathf.Max(1, LevelFor(EffectiveXp));
            var target = _track.Q<VisualElement>($"season-tier-{level}");
            if (target == null) return;

            Rect view = viewport.worldBound;
            Rect tier = target.worldBound;
            if (view.width <= 1f || tier.width <= 1f || float.IsNaN(view.x) || float.IsNaN(tier.x))
                return;

            // Offset actual + desplazamiento en pantalla hasta centrar la columna:
            // worldBound ya lleva el translate aplicado, así que la diferencia es
            // lo que hay que mover el contenido. El clamp usa el rango vigente.
            float want = _vertical
                ? scroller.value + (tier.yMin + tier.height * 0.5f) - (view.yMin + view.height * 0.5f)
                : scroller.value + (tier.xMin + tier.width * 0.5f) - (view.xMin + view.width * 0.5f);
            scroller.value = Mathf.Clamp(want, scroller.lowValue, scroller.highValue);
            _trackScrollPending = false;
        }

        private void ScrollTrack(float pages)
        {
            if (_trackScroll == null) return;
            var scroller = _vertical ? _trackScroll.verticalScroller : _trackScroll.horizontalScroller;
            if (scroller == null) return;
            float viewport = _trackScroll.contentViewport != null
                ? (_vertical ? _trackScroll.contentViewport.layout.height : _trackScroll.contentViewport.layout.width)
                : 0f;
            float page = Mathf.Max(240f, viewport * 0.8f);
            scroller.value = Mathf.Clamp(scroller.value + page * pages, scroller.lowValue, scroller.highValue);
        }

        // ── Escala de la pista: SIN scroll vertical ─────────────────────
        //
        // El cuerpo es una columna fija (banners + pista) y no scrollea en
        // vertical: para que las dos vías quepan siempre, la pista se mide y
        // se escala. Las medidas siguientes son el valor de diseño (k = 1) y
        // se multiplican por k = viewport / StackHeight. El ancho escala con
        // el alto para conservar la proporción del marco (reward_slot_*.png
        // con scale-to-fit): si no, el slot saldría con bandas vacías.

        private const float DesignPadTop = 18f;
        private const float DesignPadBottom = 22f;
        private const float DesignCardMargin = 14f;
        private const float DesignTick = 22f;
        private const float DesignTickW = 3f;
        private const float DesignLine = 6f;
        private const float DesignMedal = 128f;
        private const float DesignCardH = 276f;
        private const float DesignCardW = 300f;
        private const float DesignTierW = 330f;

        // Relleno de la carta = ventana segura del marco, medida píxel a
        // píxel sobre reward_slot_basic/premium.png (corona arriba,
        // remate abajo, filigrana lateral). No es estético: es lo que
        // evita que el contenido se monte sobre el oro.
        private const float DesignBasicPadTop = 16f;
        private const float DesignBasicPadBottom = 25f;
        private const float DesignBasicPadSide = 24f;
        private const float DesignPremiumPadTop = 56f;
        private const float DesignPremiumPadBottom = 26f;
        private const float DesignPremiumPadSide = 35f;

        // Interior de la carta (k = 1): se escala entero para que la
        // carta sea una copia fiel del diseño a cualquier escala. Sin
        // esto, el texto se queda a tamaño fijo y en ventanas bajas se
        // sale de la ventana segura del marco.
        private const float DesignArtH = 96f;
        private const float DesignArtMin = 20f;
        private const float DesignArtGap = 4f;
        private const float DesignIconFont = 34f;
        private const float DesignIconFontPremium = 26f;
        private const float DesignIconH = 44f;
        private const float DesignIconHPremium = 36f;
        private const float DesignIconMin = 24f;
        private const float DesignNameFont = 14f;
        private const float DesignNameFontPremium = 12f;
        private const float DesignNameH = 20f;
        private const float DesignNameHPremium = 30f;
        private const float DesignAmountFont = 21f;
        private const float DesignAmountFontPremium = 20f;
        private const float DesignAmountH = 26f;
        private const float DesignAmountHPremium = 24f;
        private const float DesignTagFont = 14f;
        private const float DesignTagFontPremium = 11f;
        private const float DesignTagH = 22f;
        private const float DesignClaimFont = 12f;
        private const float DesignClaimFontPremium = 11f;
        private const float DesignClaimH = 28f;
        private const float DesignClaimHPremium = 26f;
        private const float DesignClaimGap = 4f;
        private const float DesignClaimPadX = 16f;

        private const float DesignNumFont = 34f;
        private const float DesignNumOffset = 18f;
        private const float DesignCheck = 28f;
        private const float DesignCheckOffset = 8f;
        private const float DesignCheckFont = 15f;

        /// <summary>Alto de la pila vertical completa a escala 1: 792px.</summary>
        private const float StackHeight =
            DesignPadTop + DesignPadBottom + DesignMedal
            + 2f * (DesignCardMargin + DesignTick + DesignCardH);

        /// <summary>Nunca por debajo del 50%: es el mínimo legible del interior.</summary>
        private const float MinScale = 0.5f;

        /// <summary>Escala aplicada la última vez (0 = pendiente de pintar).</summary>
        private float _trackScale;

        /// <summary>Queda un centrado de la pista por aplicar (layout pendiente).</summary>
        private bool _trackScrollPending;

        /// <summary>
        /// Ajusta la pista al alto disponible. Se dispara con la geometría del
        /// ScrollView (primer layout y redimensionado) y tras cada repintado.
        /// Si la escala no cambia, no toca nada.
        /// </summary>
        private void FitTrack()
        {
            if (_track == null || _trackScroll == null) return;
            var viewport = _trackScroll.contentViewport;
            if (viewport == null) return;

            if (_vertical)
            {
                FitTrackVertical(viewport);
                return;
            }

            float avail = viewport.layout.height;
            if (avail <= 1f) return;

            float k = Mathf.Clamp(avail / StackHeight, MinScale, 1f);
            if (Mathf.Abs(k - _trackScale) < 0.005f) return;
            _trackScale = k;

            _track.style.paddingTop = DesignPadTop * k;
            _track.style.paddingBottom = DesignPadBottom * k;

            float medal = DesignMedal * k;
            float check = DesignCheck * k;

            foreach (var tier in _track.Children())
            {
                tier.style.width = DesignTierW * k;

                foreach (var el in tier.Children())
                {
                    if (el.ClassListContains("season-reward"))
                    {
                        bool premium = el.ClassListContains("season-reward-premium");
                        el.style.width = DesignCardW * k;
                        el.style.height = DesignCardH * k;
                        el.style.marginTop = DesignCardMargin * k;
                        el.style.paddingTop = (premium ? DesignPremiumPadTop : DesignBasicPadTop) * k;
                        el.style.paddingBottom = (premium ? DesignPremiumPadBottom : DesignBasicPadBottom) * k;
                        el.style.paddingLeft = (premium ? DesignPremiumPadSide : DesignBasicPadSide) * k;
                        el.style.paddingRight = el.style.paddingLeft;
                        ScaleCardInterior(el, premium, k);
                    }
                    else if (el.ClassListContains("season-tick"))
                    {
                        el.style.height = DesignTick * k;
                        el.style.width = DesignTickW * k;
                    }
                    else if (el.ClassListContains("season-node"))
                    {
                        el.style.height = medal;
                        foreach (var part in el.Children())
                        {
                            if (part.ClassListContains("season-node-line"))
                            {
                                part.style.height = DesignLine * k;
                                continue;
                            }
                            if (!part.ClassListContains("season-medal")) continue;
                            part.style.width = medal;
                            part.style.height = medal;
                            foreach (var inner in part.Children())
                            {
                                if (inner.ClassListContains("season-medal-num"))
                                {
                                    inner.style.fontSize = DesignNumFont * k;
                                    inner.style.marginTop = DesignNumOffset * k;
                                }
                                else if (inner.ClassListContains("season-medal-check"))
                                {
                                    inner.style.width = check;
                                    inner.style.height = check;
                                    inner.style.right = DesignCheckOffset * k;
                                    inner.style.bottom = DesignCheckOffset * k;
                                    inner.style.fontSize = DesignCheckFont * k;
                                    inner.style.borderTopLeftRadius = check * 0.5f;
                                    inner.style.borderTopRightRadius = check * 0.5f;
                                    inner.style.borderBottomLeftRadius = check * 0.5f;
                                    inner.style.borderBottomRightRadius = check * 0.5f;
                                }
                            }
                        }
                    }
                }
            }
        }

        // ── Pista vertical (móvil en vertical) ──────────────────────────
        //
        // Cada nivel es una fila: carta libre · tick · medallón · tick · carta real.
        // La escala sale del ANCHO disponible (no del alto) y puede pasar de 1
        // para que cartas y textos se lean bien en pantallas pequeñas.

        private const float VerticalRowGap = 10f;
        private const float VerticalRowW = DesignCardW * 2f + DesignTick * 2f + DesignMedal;
        private const float VerticalMaxScale = 1.4f;

        private void FitTrackVertical(VisualElement viewport)
        {
            float avail = viewport.layout.width;
            if (avail <= 1f) return;

            float k = Mathf.Clamp(avail / VerticalRowW, MinScale, VerticalMaxScale);
            if (Mathf.Abs(k - _trackScale) < 0.005f) return;
            _trackScale = k;

            _track.style.paddingTop = 10f * k;
            _track.style.paddingBottom = 24f * k;
            _track.style.paddingLeft = 0f;
            _track.style.paddingRight = 0f;

            float medal = DesignMedal * k;
            float rowH = (DesignCardH + 2f * VerticalRowGap) * k;

            if (_laneHead != null)
            {
                _laneHead.style.width = VerticalRowW * k;
                _laneLibre.style.width = DesignCardW * k;
                _laneReal.style.width = DesignCardW * k;
            }

            foreach (var tier in _track.Children())
            {
                tier.style.width = VerticalRowW * k;
                tier.style.height = rowH;

                foreach (var el in tier.Children())
                {
                    if (el.ClassListContains("season-reward"))
                    {
                        bool premium = el.ClassListContains("season-reward-premium");
                        el.style.width = DesignCardW * k;
                        el.style.height = DesignCardH * k;
                        el.style.marginTop = 0f;
                        el.style.paddingTop = (premium ? DesignPremiumPadTop : DesignBasicPadTop) * k;
                        el.style.paddingBottom = (premium ? DesignPremiumPadBottom : DesignBasicPadBottom) * k;
                        el.style.paddingLeft = (premium ? DesignPremiumPadSide : DesignBasicPadSide) * k;
                        el.style.paddingRight = el.style.paddingLeft;
                        ScaleCardInterior(el, premium, k);
                    }
                    else if (el.ClassListContains("season-tick"))
                    {
                        el.style.width = DesignTick * k;
                        el.style.height = DesignTickW * k;
                    }
                    else if (el.ClassListContains("season-node"))
                    {
                        el.style.width = medal;
                        el.style.height = rowH;
                        foreach (var part in el.Children())
                        {
                            if (part.ClassListContains("season-node-line"))
                            {
                                part.style.width = DesignLine * k;
                                continue;
                            }
                            if (part.ClassListContains("season-medal"))
                            {
                                part.style.width = medal;
                                part.style.height = medal;
                                ScaleMedalInterior(part, k);
                            }
                        }
                    }
                }
            }
        }

        private static void ScaleMedalInterior(VisualElement medalEl, float k)
        {
            float check = DesignCheck * k;
            foreach (var inner in medalEl.Children())
            {
                if (inner.ClassListContains("season-medal-num"))
                {
                    inner.style.fontSize = DesignNumFont * k;
                    inner.style.marginTop = DesignNumOffset * k;
                }
                else if (inner.ClassListContains("season-medal-check"))
                {
                    inner.style.width = check;
                    inner.style.height = check;
                    inner.style.right = DesignCheckOffset * k;
                    inner.style.bottom = DesignCheckOffset * k;
                    inner.style.fontSize = DesignCheckFont * k;
                    inner.style.borderTopLeftRadius = check * 0.5f;
                    inner.style.borderTopRightRadius = check * 0.5f;
                    inner.style.borderBottomLeftRadius = check * 0.5f;
                    inner.style.borderBottomRightRadius = check * 0.5f;
                }
            }
        }

        /// <summary>
        /// Escala el interior de una carta (arte, nombre, valor y píldora)
        /// con la misma k que la caja: a k = 0,6 el texto mide 0,6 de su
        /// tamaño de diseño, así la carta es una copia fiel y nada se
        /// sale de la ventana segura del marco.
        /// </summary>
        private static void ScaleCardInterior(VisualElement card, bool premium, float k)
        {
            foreach (var child in card.Children())
            {
                if (child.ClassListContains("season-reward-art"))
                {
                    child.style.height = DesignArtH * k;
                    child.style.minHeight = DesignArtMin * k;
                    child.style.marginBottom = DesignArtGap * k;
                }
                else if (child.ClassListContains("season-reward-icon"))
                {
                    child.style.fontSize = (premium ? DesignIconFontPremium : DesignIconFont) * k;
                    child.style.height = (premium ? DesignIconHPremium : DesignIconH) * k;
                    child.style.minHeight = DesignIconMin * k;
                }
                else if (child.ClassListContains("season-reward-name"))
                {
                    child.style.fontSize = (premium ? DesignNameFontPremium : DesignNameFont) * k;
                    child.style.height = (premium ? DesignNameHPremium : DesignNameH) * k;
                }
                else if (child.ClassListContains("season-reward-amount"))
                {
                    bool tag = child.ClassListContains("season-reward-amount-tag");
                    child.style.fontSize = (tag ? (premium ? DesignTagFontPremium : DesignTagFont) : premium ? DesignAmountFontPremium : DesignAmountFont) * k;
                    child.style.height = (tag ? DesignTagH : premium ? DesignAmountHPremium : DesignAmountH) * k;
                }
                else if (child.ClassListContains("season-claim"))
                {
                    float h = (premium ? DesignClaimHPremium : DesignClaimH) * k;
                    child.style.fontSize = (premium ? DesignClaimFontPremium : DesignClaimFont) * k;
                    child.style.height = h;
                    child.style.marginTop = DesignClaimGap * k;
                    child.style.paddingLeft = DesignClaimPadX * k;
                    child.style.paddingRight = DesignClaimPadX * k;
                    child.style.borderTopLeftRadius = h * 0.5f;
                    child.style.borderTopRightRadius = h * 0.5f;
                    child.style.borderBottomLeftRadius = h * 0.5f;
                    child.style.borderBottomRightRadius = h * 0.5f;
                }
            }
        }

        /// <summary>
        /// Columna de nivel en línea temporal: carta gratuita arriba, tick
        /// vertical, nudo (media-línea + medallón SOBRE la barra + media-línea),
        /// tick vertical y carta real abajo. Todo centrado en la columna.
        /// </summary>
        private VisualElement BuildTier(int tier, bool unlocked, bool premium, int level)
        {
            var col = new VisualElement { name = $"season-tier-{tier}" };
            col.AddToClassList("season-tier");
            if (unlocked) col.AddToClassList("season-tier-unlocked");
            else col.AddToClassList("season-tier-locked");

            col.Add(BuildRewardCard(tier, premium: false, unlocked: unlocked));

            col.Add(BuildTick(unlocked));

            // Nudo sobre la barra: la línea continua pasa por el medallón.
            var node = new VisualElement();
            node.AddToClassList("season-node");
            node.pickingMode = PickingMode.Ignore;

            var lineL = new VisualElement();
            lineL.AddToClassList("season-node-line");
            if (unlocked) lineL.AddToClassList("season-node-line-done");
            if (tier == 1) lineL.AddToClassList("season-node-line-hidden");
            node.Add(lineL);

            // Medallón del nivel (seasonpass_tier.png por USS + respaldo por código).
            // El ✓ marca COBRO REAL (persistido), no nivel: el XP derivado puede
            // bajar (reseteo semanal) y el nivel caerse, pero lo cobrado sigue cobrado.
            var medal = new VisualElement();
            medal.AddToClassList("season-medal");
            SeasonPassSprites.Apply(medal, SeasonPassSprites.Tier);
            var num = new Label(tier.ToString("00"));
            num.AddToClassList("season-medal-num");
            num.pickingMode = PickingMode.Ignore;
            medal.Add(num);
            bool tierClaimed = IsBasicClaimed(tier) || IsPremiumClaimed(tier);
            if (tierClaimed)
            {
                var check = new Label("✓");
                check.AddToClassList("season-medal-check");
                check.pickingMode = PickingMode.Ignore;
                medal.Add(check);
            }
            medal.tooltip = tierClaimed ? $"Nivel {tier} cobrado"
                : unlocked ? $"Nivel {tier} desbloqueado"
                : $"Nivel {tier} · te faltan {(tier * XpPerTier - EffectiveXp):N0} XP";
            node.Add(medal);

            var lineR = new VisualElement();
            lineR.AddToClassList("season-node-line");
            if (level > tier) lineR.AddToClassList("season-node-line-done");
            if (tier == TierCount) lineR.AddToClassList("season-node-line-hidden");
            node.Add(lineR);

            col.Add(node);

            col.Add(BuildTick(unlocked));

            col.Add(BuildRewardCard(tier, premium: true, unlocked: unlocked && premium, needsPremium: !premium));

            return col;
        }

        /// <summary>Línea vertical que une cada carta con la barra central.</summary>
        private static VisualElement BuildTick(bool done)
        {
            var tick = new VisualElement();
            tick.AddToClassList("season-tick");
            if (done) tick.AddToClassList("season-tick-done");
            tick.pickingMode = PickingMode.Ignore;
            return tick;
        }

        private VisualElement BuildRewardCard(int tier, bool premium, bool unlocked, bool needsPremium = false)
        {
            Reward r = RewardAt(tier, premium);
            bool claimed = premium ? IsPremiumClaimed(tier) : IsBasicClaimed(tier);

            var card = new VisualElement();
            card.AddToClassList("season-reward");
            card.AddToClassList(premium ? "season-reward-premium" : "season-reward-basic");
            if (claimed) card.AddToClassList("season-reward-claimed");
            else if (unlocked) card.AddToClassList("season-reward-ready");
            else card.AddToClassList("season-reward-locked");

            // El fondo (slot basic / premium) viene del USS; respaldo por código.
            SeasonPassSprites.Apply(card, premium ? SeasonPassSprites.SlotPremium : SeasonPassSprites.SlotBasic);

            // Arte del objeto si su categoría trae miniatura; si no, el emoji.
            // Rework premium: el frame lleva marca interior (el contenedor no se toca).
            var art = ArtFor(r);
            if (art != null)
            {
                var frame = new VisualElement();
                frame.AddToClassList("season-reward-art");
                if (premium) frame.AddToClassList("season-reward-art-premium");
                frame.pickingMode = PickingMode.Ignore;
                frame.style.backgroundImage = new StyleBackground(art);
                card.Add(frame);
            }
            else
            {
                var icon = new Label(r.icon);
                icon.AddToClassList("season-reward-icon");
                icon.pickingMode = PickingMode.Ignore;
                card.Add(icon);
            }

            var name = new Label(r.name.ToUpperInvariant());
            name.AddToClassList("season-reward-name");
            if (premium) name.AddToClassList(NameClassFor(r));
            name.pickingMode = PickingMode.Ignore;
            card.Add(name);

            var amount = new Label(TagFor(r));
            amount.AddToClassList("season-reward-amount");
            if (r.kind != RewardKind.Gambits)
                amount.AddToClassList("season-reward-amount-tag");
            if (r.kind == RewardKind.Skin && r.index >= 0)
                ShopRarity.StyleCardLabel(amount, PieceSkinManager.GetSkinRarity(r.index));
            amount.pickingMode = PickingMode.Ignore;
            card.Add(amount);

            if (claimed)
            {
                var done = new Label("✓ COBRADO");
                done.AddToClassList("season-claim");
                done.AddToClassList("season-claim-done");
                card.Add(done);
            }
            else if (needsPremium)
            {
                var lockPill = new Label("🔒 REAL");
                lockPill.AddToClassList("season-claim");
                lockPill.AddToClassList("season-claim-premium");
                card.Add(lockPill);
            }
            else if (unlocked && !IsPreSeason)
            {
                var btn = new Button(() => OnClaim(tier, premium, r)) { text = "COBRAR" };
                btn.AddToClassList("season-claim");
                btn.AddToClassList("season-claim-ready");
                btn.RegisterCallback<ClickEvent>(evt => evt.StopPropagation());
                card.Add(btn);
            }
            else
            {
                var locked = new Label($"NIVEL {tier}");
                locked.AddToClassList("season-claim");
                locked.AddToClassList("season-claim-locked");
                card.Add(locked);
            }

            card.tooltip = $"{(premium ? "Real" : "Libre")} · Nivel {tier} · {r.name} · {TagFor(r)}"
                         + (claimed ? " (cobrado)" : unlocked ? "" : " (bloqueado)");
            return card;
        }

        // ── Acciones ────────────────────────────────────────────────────

        /// <summary>
        /// Entrega el premio y <b>verifica</b> que quedó en posesión del jugador
        /// (saldo, propiedad de skin/variante/animación/fondo/tablero). Devuelve
        /// false si no se pudo completar (catálogo, tope o fallo de guardado):
        /// entonces el nivel NO se consume y se puede cobrar de nuevo.
        /// Los Gambits del pase usan la fuente SeasonPass con bypassCaps: son un
        /// derecho ya ganado y los topes diarios de farming no deben recortarlos.
        /// </summary>
        private bool TryGrant(Reward r, int tier, bool premium, out string detail)
        {
            detail = null;
            string where = $"Pase T{tier} {(premium ? "Real" : "Libre")}";
            string onFail = $"{r.name} · no se pudo desbloquear; vuelve a intentarlo";

            switch (r.kind)
            {
                case RewardKind.Gambits:
                {
                    if (r.gambits <= 0)
                    {
                        detail = "Recompensa vacía";
                        return false;
                    }
                    GambitPayout payout;
                    try
                    {
                        payout = GambitEconomy.Earn(r.gambits, GambitSource.SeasonPass,
                            meta: "seasonpass", note: where, bypassCaps: true);
                    }
                    catch (Exception e)
                    {
                        Debug.LogWarning($"[SeasonPassModal] No se pudo abonar la recompensa: {e.Message}");
                        detail = onFail;
                        return false;
                    }
                    if (payout.granted < r.gambits)
                    {
                        detail = payout.limitReason != null ? $"{payout.limitReason} · vuelve a intentarlo" : onFail;
                        return false;
                    }
                    detail = $"{r.gambits:N0} Gambits · {(premium ? "Gambito Real" : "Gambito Libre")}";
                    return true;
                }

                case RewardKind.Reroll:
                    if (!DailyMissions.CanReroll)
                    {
                        detail = "Ya usaste el cambio de hoy: vuelve mañana";
                        return false;
                    }
                    for (int slot = 0; slot < DailyMissions.Slots; slot++)
                    {
                        if (DailyMissions.Reroll(slot))
                        {
                            detail = "Misión diaria cambiada";
                            return true;
                        }
                    }
                    detail = "No hay misiones que cambiar";
                    return false;

                case RewardKind.Skin:
                {
                    // El índice de la tabla se resuelve al cargar; si el catálogo
                    // cambió, se vuelve a buscar por id antes de rendirse.
                    int idx = string.IsNullOrEmpty(r.refId) ? -1 : PieceSkinManager.GetIndexById(r.refId);
                    if (idx < 0) idx = r.index;
                    if (idx < 0)
                    {
                        Debug.LogWarning($"[SeasonPassModal] Skin «{r.refId}» no está en el catálogo.");
                        detail = onFail;
                        return false;
                    }
                    if (PieceSkinManager.IsOwned(idx))
                    {
                        detail = $"{r.name} · ya la tenías";
                        return true;
                    }
                    PieceSkinManager.OwnSkin(idx);
                    if (!PieceSkinManager.IsOwned(idx))
                    {
                        Debug.LogError($"[SeasonPassModal] OwnSkin no quedó persistido para «{r.refId}».");
                        detail = onFail;
                        return false;
                    }
                    detail = $"{r.name} · pieza desbloqueada";
                    return true;
                }

                case RewardKind.Variant:
                {
                    bool verified;
                    switch (r.refId)
                    {
                        case "necromancer":
                            if (PieceLoadoutManager.IsNecroOwned()) { detail = $"{r.name} · ya la tenías"; return true; }
                            PieceLoadoutManager.OwnNecro();
                            verified = PieceLoadoutManager.IsNecroOwned();
                            break;
                        case "lancer":
                            if (PieceLoadoutManager.IsLancerOwned()) { detail = $"{r.name} · ya la tenías"; return true; }
                            PieceLoadoutManager.OwnLancer();
                            verified = PieceLoadoutManager.IsLancerOwned();
                            break;
                        case "rider":
                            if (PieceLoadoutManager.IsRiderOwned()) { detail = $"{r.name} · ya la tenías"; return true; }
                            PieceLoadoutManager.OwnRider();
                            verified = PieceLoadoutManager.IsRiderOwned();
                            break;
                        case "fragua":
                            if (PieceLoadoutManager.IsFraguaOwned()) { detail = $"{r.name} · ya la tenías"; return true; }
                            PieceLoadoutManager.OwnFragua();
                            verified = PieceLoadoutManager.IsFraguaOwned();
                            break;
                        default:
                            Debug.LogWarning($"[SeasonPassModal] Variante desconocida «{r.refId}».");
                            detail = onFail;
                            return false;
                    }
                    if (!verified)
                    {
                        Debug.LogError($"[SeasonPassModal] Own no quedó persistido para «{r.refId}».");
                        detail = onFail;
                        return false;
                    }
                    GambitProgress.SyncVariantsOwned();
                    detail = $"{r.name} · variante desbloqueada";
                    return true;
                }

                case RewardKind.Animation:
                {
                    // Own() y no OwnAndEquip(): regalar no debe pisar la equipped.
                    bool owned, verified;
                    if (r.refId == DefeatFx.AnimId)
                    {
                        owned = DefeatFx.IsOwned();
                        if (!owned) DefeatFx.Own();
                        verified = DefeatFx.IsOwned();
                    }
                    else if (r.refId == DoubleCheckFx.AnimId)
                    {
                        owned = DoubleCheckFx.IsOwned();
                        if (!owned) DoubleCheckFx.Own();
                        verified = DoubleCheckFx.IsOwned();
                    }
                    else if (r.refId == BrilliantFx.AnimId)
                    {
                        owned = BrilliantFx.IsOwned();
                        if (!owned) BrilliantFx.Own();
                        verified = BrilliantFx.IsOwned();
                    }
                    else if (r.refId == ForkCometFx.AnimId)
                    {
                        owned = ForkCometFx.IsOwned();
                        if (!owned) ForkCometFx.Own();
                        verified = ForkCometFx.IsOwned();
                    }
                    else
                    {
                        Debug.LogWarning($"[SeasonPassModal] Animación desconocida «{r.refId}».");
                        detail = onFail;
                        return false;
                    }
                    if (owned) { detail = $"{r.name} · ya la tenías"; return true; }
                    if (!verified)
                    {
                        Debug.LogError($"[SeasonPassModal] Own() no quedó persistido para «{r.refId}».");
                        detail = onFail;
                        return false;
                    }
                    detail = $"{r.name} · animación desbloqueada";
                    return true;
                }

                case RewardKind.Backdrop:
                {
                    if (r.index < 0 || r.index >= BackdropManager.ThemeCount)
                    {
                        detail = onFail;
                        return false;
                    }
                    if (BackdropManager.IsUnlocked(r.index))
                    {
                        detail = $"{r.name} · ya lo tenías";
                        return true;
                    }
                    BackdropManager.Unlock(r.index);
                    if (!BackdropManager.IsUnlocked(r.index))
                    {
                        Debug.LogError($"[SeasonPassModal] Unlock no quedó persistido para fondo #{r.index}.");
                        detail = onFail;
                        return false;
                    }
                    detail = $"{r.name} · fondo desbloqueado";
                    return true;
                }

                case RewardKind.Board:
                {
                    if (r.index < 0 || r.index >= BoardBackgroundManager.ThemeCount)
                    {
                        detail = onFail;
                        return false;
                    }
                    if (BoardBackgroundManager.IsUnlocked(r.index))
                    {
                        detail = $"{r.name} · ya lo tenías";
                        return true;
                    }
                    BoardBackgroundManager.Unlock(r.index);
                    if (!BoardBackgroundManager.IsUnlocked(r.index))
                    {
                        Debug.LogError($"[SeasonPassModal] Unlock no quedó persistido para tablero #{r.index}.");
                        detail = onFail;
                        return false;
                    }
                    detail = $"{r.name} · tablero desbloqueado";
                    return true;
                }

                default:
                    detail = onFail;
                    return false;
            }
        }

        private void OnClaim(int tier, bool premium, Reward reward)
        {
            if (_claimAnimating) return;

            // El pase todavía no empezó: nada es cobrable (ni aunque el nivel
            // esté desbloqueado por XP de antes).
            if (IsPreSeason)
            {
                _onToast?.Invoke("Pase de pretemporada",
                    $"La temporada arranca el {SeasonStart:dd/MM} · el XP empieza a contar ese día");
                WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
                return;
            }

            // Temporada cerrada: el overlay tapa los botones, pero si alguna
            // tarjeta quedó viva (o se fuerza por código) no se cobra nada.
            if (IsClosed)
            {
                _onToast?.Invoke("Temporada cerrada", "La temporada 2 abre el 1 de enero.");
                WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
                return;
            }

            if (LevelFor(EffectiveXp) < tier) return;
            if (premium && !HasPremium)
            {
                _onToast?.Invoke("Gambito Real", "Activa la vía real para cobrar esta recompensa");
                return;
            }
            if (premium ? IsPremiumClaimed(tier) : IsBasicClaimed(tier)) return;

            if (!TryGrant(reward, tier, premium, out string detail))
            {
                _onToast?.Invoke($"Nivel {tier} sin cobrar", detail ?? "El premio no está disponible ahora");
                WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
                return;
            }

            SetClaimed(tier, premium);
            WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
            GambitProgress.NotifyChanged(); // repinta la pista vía la suscripción a OnChanged
            ShowClaimOverlay(reward, tier, premium, detail);
        }

        // ── Animación de reclamación: overlay + pop de la recompensa ────
        //
        // Al cobrar se superpone una capa oscura a todo el modal y la tarjeta
        // de la recompensa entra con rebote (ease-out-back), los textos suben
        // con desfase, los destellos titilan durante la pausa y todo sale con
        // fundido. Mientras el overlay está vivo no se puede cobrar otra vez.

        private void ShowClaimOverlay(Reward reward, int tier, bool premium, string detail)
        {
            _claimToastTitle = $"Nivel {tier} cobrado";
            _claimToastDetail = detail;

            if (_root == null)
            {
                // Sin raíz no hay animación posible: el cobro ya está hecho.
                FinishClaimOverlay();
                return;
            }

            _claimTicker?.Pause();
            _claimOverlay?.RemoveFromHierarchy();
            _claimHover = false;
            _claimDismissRequested = false;
            _claimFitScale = 1f;

            Color gold = new Color(0.949f, 0.831f, 0.478f);
            Color goldDeep = new Color(0.827f, 0.678f, 0.278f);
            Color ink = new Color(0.109f, 0.070f, 0.020f);

            var overlay = new VisualElement();
            overlay.name = "season-claim-overlay";
            overlay.style.position = Position.Absolute;
            overlay.style.left = 0;
            overlay.style.top = 0;
            overlay.style.right = 0;
            overlay.style.bottom = 0;
            overlay.style.justifyContent = Justify.Center;
            overlay.style.alignItems = Align.Center;
            overlay.style.backgroundColor = new Color(0.008f, 0.016f, 0.04f, 0f);
            overlay.pickingMode = PickingMode.Position;
            overlay.focusable = true;

            // Tocar en cualquier lado cierra; el botón del pie hace lo mismo.
            overlay.RegisterCallback<ClickEvent>(_ => DismissClaimOverlay());
            overlay.RegisterCallback<KeyDownEvent>(evt =>
            {
                if (evt.keyCode != KeyCode.Escape && evt.keyCode != KeyCode.Return && evt.keyCode != KeyCode.Space) return;
                evt.StopPropagation();
                DismissClaimOverlay();
            });

            var card = new VisualElement();
            card.name = "season-claim-card";
            card.style.width = ClaimCardWidth;
            card.style.height = ClaimCardHeight;
            card.style.alignItems = Align.Center;
            card.style.opacity = 0f;
            card.style.scale = new Scale(new Vector2(0.45f, 0.45f));

            // Base de respaldo: si no carga el arte generado sigue siendo una tarjeta
            // legible (mismo navy/borde dorado de antes). La placa de Flow va encima.
            card.style.backgroundColor = new Color(0.043f, 0.071f, 0.149f, 0.97f);
            SetRadius(card, 20);

            // La tarjeta mantiene la proporción de la placa y se encoge si la
            // ventana no da el alto: antes se recortaba en pantallas bajas.
            overlay.RegisterCallback<GeometryChangedEvent>(evt =>
            {
                if (_claimOverlay != overlay) return;
                if (evt.newRect.width <= 1f || evt.newRect.height <= 1f) return;
                float fit = Mathf.Min(
                    (evt.newRect.width - 24f) / ClaimCardWidth,
                    (evt.newRect.height - 24f) / ClaimCardHeight);
                _claimFitScale = Mathf.Clamp(Mathf.Min(1f, fit), 0.4f, 1f);
            });

            // El puntero sobre la tarjeta congela el cierre automático: da tiempo
            // a leer el premio sin que el modal se escape solo.
            card.RegisterCallback<PointerEnterEvent>(_ => _claimHover = true);
            card.RegisterCallback<PointerLeaveEvent>(_ => _claimHover = false);

            // Placa ornamental (Flow): filigrana dorada sobre navy, a sangre de tarjeta.
            // Si falta el arte, la tarjeta dibuja su propio borde dorado.
            bool hasPanel = ClaimArt.Get(ClaimArt.Panel) != null;
            if (!hasPanel) SetBorder(card, 2, new Color(gold.r, gold.g, gold.b, 0.9f));

            var panel = ClaimArt.Image(ClaimArt.Panel, ClaimCardWidth, ClaimCardHeight);
            panel.style.position = Position.Absolute;
            panel.style.left = 0;
            panel.style.top = 0;
            panel.style.right = 0;
            panel.style.bottom = 0;
            card.Add(panel);


            var content = new VisualElement();
            content.style.flexGrow = 1;
            content.style.width = Length.Percent(100f);
            content.style.alignItems = Align.Center;
            // El contenido vive entre el escudo superior y el ornamento inferior
            // de la placa: 138 px arriba (el escudo baja más que la filigrana)
            // y 106 px abajo los dejan libres.
            content.style.paddingLeft = 36;
            content.style.paddingRight = 36;
            content.style.paddingTop = 138;
            content.style.paddingBottom = 106;
            content.pickingMode = PickingMode.Ignore;

            // Antetítulo con dos filetes: jerarquía sin encajonar el texto sobre
            // el escudo de la placa.
            var kickerRow = new VisualElement();
            kickerRow.style.flexDirection = FlexDirection.Row;
            kickerRow.style.alignItems = Align.Center;
            kickerRow.style.justifyContent = Justify.Center;
            kickerRow.style.width = Length.Percent(100f);
            kickerRow.style.height = 16;
            kickerRow.style.marginTop = 0;
            kickerRow.style.flexShrink = 0;
            kickerRow.pickingMode = PickingMode.Ignore;

            var ruleL = new VisualElement();
            ruleL.style.width = 30;
            ruleL.style.height = 1;
            ruleL.style.backgroundColor = new Color(gold.r, gold.g, gold.b, 0.5f);
            kickerRow.Add(ruleL);

            var kicker = new Label(premium ? "RECOMPENSA REAL COBRADA" : "RECOMPENSA COBRADA");
            kicker.style.fontSize = 10f;
            kicker.style.unityFontStyleAndWeight = FontStyle.Bold;
            kicker.style.color = gold;
            kicker.style.letterSpacing = 2.2f;
            kicker.style.marginLeft = 10;
            kicker.style.marginRight = 10;
            kicker.style.marginTop = 0;
            kicker.style.marginBottom = 0;
            kicker.style.unityTextAlign = TextAnchor.MiddleCenter;
            kickerRow.Add(kicker);

            var ruleR = new VisualElement();
            ruleR.style.width = 30;
            ruleR.style.height = 1;
            ruleR.style.backgroundColor = new Color(gold.r, gold.g, gold.b, 0.5f);
            kickerRow.Add(ruleR);
            content.Add(kickerRow);

            // Cinta dorada con el nombre del premio (texto oscuro sobre el oro).
            bool hasRibbon = ClaimArt.Get(ClaimArt.Ribbon) != null;
            var ribbon = new VisualElement();
            ribbon.style.width = 322;
            ribbon.style.height = hasRibbon ? 104 : 40;
            ribbon.style.marginTop = 0;
            ribbon.style.marginBottom = 0;
            ribbon.style.flexShrink = 0;
            ribbon.pickingMode = PickingMode.Ignore;
            var ribbonArt = ClaimArt.Image(ClaimArt.Ribbon, 322, 104);
            ribbonArt.style.position = Position.Absolute;
            ribbonArt.style.left = 0;
            ribbonArt.style.top = 0;
            ribbonArt.style.right = 0;
            ribbonArt.style.bottom = 0;
            ribbon.Add(ribbonArt);

            // La cinta solo deja ~120 px útiles entre su marco grabado (el arte
            // se ajusta con Contain y el lienzo trae márgenes). El ajuste real
            // del nombre se hace más abajo, ya dentro del panel, para medir con
            // la fuente del tema y no con la de respaldo.
            const float ribbonTextWidth = 112f;
            var name = new Label(reward.name);
            name.style.position = Position.Absolute;
            name.style.left = 101;
            name.style.right = 101;
            name.style.top = hasRibbon ? 22 : 0;
            name.style.bottom = hasRibbon ? 22 : 0;
            name.style.fontSize = 20f;
            name.style.unityFontStyleAndWeight = FontStyle.Bold;
            name.style.color = hasRibbon ? ink : gold;
            name.style.unityTextAlign = TextAnchor.MiddleCenter;
            name.style.whiteSpace = WhiteSpace.Normal;

            ribbon.Add(name);
            content.Add(ribbon);

            // Escenario del premio: emblema solar de Flow detrás + miniatura del objeto.
            const float stageSize = 130f;
            var stage = new VisualElement();
            stage.style.width = stageSize;
            stage.style.height = stageSize;
            stage.style.marginTop = 0;
            stage.style.marginBottom = 0;
            stage.style.flexShrink = 0;
            stage.pickingMode = PickingMode.Ignore;

            var emblem = ClaimArt.Image(ClaimArt.Emblem, stageSize, stageSize);
            emblem.style.position = Position.Absolute;
            emblem.style.left = 0;
            emblem.style.top = 0;
            emblem.style.right = 0;
            emblem.style.bottom = 0;
            stage.Add(emblem);
            _claimEmblem = emblem;

            Sprite art = ArtFor(reward);
            if (art != null)
            {
                float sw = Mathf.Max(1f, art.rect.width);
                float sh = Mathf.Max(1f, art.rect.height);

                // Las skins y variantes son recortes sobre lienzos anchos con mucho
                // margen transparente: si se contiene el lienzo entero, la pieza
                // queda diminuta. Para ellas manda el alto; el ancho sobrante es
                // transparente y no se ve. Moneda, dado, fondos y tableros siguen
                // contenidos dentro del sol.
                bool isPiece = reward.kind == RewardKind.Skin || reward.kind == RewardKind.Variant;
                float boxW, boxH;
                if (isPiece)
                {
                    boxH = stageSize * 0.8f;
                    boxW = boxH * sw / sh;
                }
                else
                {
                    float box = stageSize * 0.76f;
                    if (sw >= sh)
                    {
                        boxW = box;
                        boxH = box * sh / sw;
                    }
                    else
                    {
                        boxH = box;
                        boxW = box * sw / sh;
                    }
                }

                var artBox = new VisualElement();
                artBox.style.position = Position.Absolute;
                artBox.style.left = (stageSize - boxW) * 0.5f;
                artBox.style.top = (stageSize - boxH) * 0.5f;
                artBox.style.width = boxW;
                artBox.style.height = boxH;
                artBox.style.backgroundImage = new StyleBackground(art);
                artBox.style.backgroundSize = new BackgroundSize(BackgroundSizeType.Contain);
                artBox.style.backgroundPositionX = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Center, new Length(0f)));
                artBox.style.backgroundPositionY = new StyleBackgroundPosition(new BackgroundPosition(BackgroundPositionKeyword.Center, new Length(0f)));
                artBox.style.backgroundRepeat = new StyleBackgroundRepeat(new BackgroundRepeat(Repeat.NoRepeat, Repeat.NoRepeat));
                stage.Add(artBox);
            }
            else
            {
                var icon = new Label(reward.icon);
                icon.style.position = Position.Absolute;
                icon.style.left = 0;
                icon.style.right = 0;
                icon.style.top = 34;
                icon.style.bottom = 34;
                icon.style.fontSize = 44;
                icon.style.color = gold;
                icon.style.unityTextAlign = TextAnchor.MiddleCenter;
                stage.Add(icon);
            }
            content.Add(stage);

            // Textos en un bloque para animarlos juntos (entran deslizando).
            var details = new VisualElement();
            details.style.alignItems = Align.Center;
            details.style.width = Length.Percent(100f);
            details.style.flexShrink = 0;
            details.pickingMode = PickingMode.Ignore;

            // Valor del premio en píldora: la cifra manda y no compite con el nombre.
            string tagText = TagFor(reward);
            bool rarityChip = reward.kind == RewardKind.Skin && reward.index >= 0;
            if (rarityChip)
            {
                // La rareza de la pieza manda: ribbon de la regla global.
                SkinRarity pieceRarity = PieceSkinManager.GetSkinRarity(reward.index);
                details.Add(RarityStyle.BuildBadge(RarityStyle.LabelFor(pieceRarity), 28f, 12f));
            }
            else if (!string.IsNullOrEmpty(tagText))
            {
                bool isCurrency = reward.kind == RewardKind.Gambits;
                var chip = new VisualElement();
                chip.style.flexDirection = FlexDirection.Row;
                chip.style.alignItems = Align.Center;
                chip.style.justifyContent = Justify.Center;
                chip.style.height = 25;
                chip.style.flexShrink = 0;
                chip.style.paddingLeft = 15;
                chip.style.paddingRight = 15;
                chip.style.backgroundColor = new Color(gold.r, gold.g, gold.b, 0.14f);
                chip.pickingMode = PickingMode.Ignore;
                SetBorder(chip, 1, new Color(gold.r, gold.g, gold.b, 0.6f));
                SetRadius(chip, 13);

                var chipLabel = new Label(isCurrency ? "+" + tagText : tagText);
                chipLabel.style.fontSize = 13;
                chipLabel.style.unityFontStyleAndWeight = FontStyle.Bold;
                chipLabel.style.color = gold;
                chipLabel.style.letterSpacing = 1.4f;
                chipLabel.style.marginTop = 0;
                chipLabel.style.marginBottom = 0;
                chipLabel.style.unityTextAlign = TextAnchor.MiddleCenter;
                chip.Add(chipLabel);
                details.Add(chip);
            }

            if (!string.IsNullOrEmpty(detail))
            {
                // El nombre ya está en la cinta: el pie aporta contexto nuevo
                // (destino, rareza o aviso) en vez de repetirlo.
                string subText = detail;
                if (!string.IsNullOrEmpty(reward.name) && subText.StartsWith(reward.name + " · ", StringComparison.Ordinal))
                    subText = subText.Substring(reward.name.Length + 3);

                if (reward.kind == RewardKind.Gambits)
                {
                    subText = premium
                        ? "Acreditados en tu saldo · Gambito Real"
                        : "Acreditados en tu saldo · Gambito Libre";
                }
                else if (subText.Length > 0)
                {
                    subText = char.ToUpperInvariant(subText[0]) + subText.Substring(1);
                }

                var sub = new Label(subText);
                sub.style.fontSize = 12.5f;
                sub.style.color = new Color(0.722f, 0.780f, 0.886f);
                sub.style.unityTextAlign = TextAnchor.MiddleCenter;
                sub.style.marginTop = 3;
                sub.style.marginBottom = 0;
                sub.style.maxWidth = 300;
                sub.style.whiteSpace = WhiteSpace.Normal;
                details.Add(sub);
            }

            // Pie: nivel flanqueado por dos chispas, apoyado sobre el ornamento.
            bool hasSparkle = ClaimArt.Get(ClaimArt.Sparkle) != null;
            var footer = new VisualElement();
            footer.style.flexDirection = FlexDirection.Row;
            footer.style.justifyContent = Justify.Center;
            footer.style.alignItems = Align.Center;
            footer.style.marginBottom = 3;
            footer.style.height = 15;
            footer.style.flexShrink = 0;

            var level = new Label($"NIVEL {tier} · {(premium ? "GAMBITO REAL" : "GAMBITO LIBRE")}");
            level.style.fontSize = 10;
            level.style.unityFontStyleAndWeight = FontStyle.Bold;
            level.style.color = new Color(0.639f, 0.702f, 0.824f, 0.85f);
            level.style.letterSpacing = 1.6f;
            level.style.marginTop = 0;
            level.style.marginBottom = 0;
            level.style.unityTextAlign = TextAnchor.MiddleCenter;

            if (hasSparkle)
            {
                var sparkL = ClaimArt.Image(ClaimArt.Sparkle, 14, 15);
                sparkL.style.marginRight = 8;
                sparkL.style.opacity = 0.6f;
                footer.Add(sparkL);
                footer.Add(level);
                var sparkR = ClaimArt.Image(ClaimArt.Sparkle, 14, 15);
                sparkR.style.marginLeft = 8;
                sparkR.style.opacity = 0.6f;
                footer.Add(sparkR);
            }
            else
            {
                footer.Add(level);
            }

            // Columna inferior: los textos entran deslizando, el pie y el botón
            // quedan fijos para no pisar el ornamento dorado de la placa.
            var mid = new VisualElement();
            mid.style.flexGrow = 1;
            mid.style.width = Length.Percent(100f);
            mid.style.alignItems = Align.Center;
            mid.style.paddingTop = 6;
            mid.pickingMode = PickingMode.Ignore;
            mid.Add(details);

            var spacer = new VisualElement();
            spacer.style.flexGrow = 1;
            spacer.pickingMode = PickingMode.Ignore;
            mid.Add(spacer);
            mid.Add(footer);

            // Salida explícita: antes el overlay se cerraba solo en 2 s y no
            // dejaba terminar de leer el premio.
            var cta = new Button(DismissClaimOverlay);
            cta.text = "CONTINUAR";
            cta.style.width = 196;
            cta.style.height = 34;
            cta.style.marginTop = 3;
            cta.style.flexShrink = 0;
            cta.style.paddingLeft = 0;
            cta.style.paddingRight = 0;
            cta.style.backgroundColor = goldDeep;
            cta.style.color = ink;
            cta.style.fontSize = 11.5f;
            cta.style.unityFontStyleAndWeight = FontStyle.Bold;
            cta.style.letterSpacing = 2f;
            cta.style.unityTextAlign = TextAnchor.MiddleCenter;
            SetBorder(cta, 1, gold);
            SetRadius(cta, 9);
            cta.RegisterCallback<PointerEnterEvent>(_ => cta.style.backgroundColor = gold);
            cta.RegisterCallback<PointerLeaveEvent>(_ => cta.style.backgroundColor = goldDeep);
            cta.RegisterCallback<PointerDownEvent>(_ => cta.style.backgroundColor = new Color(0.741f, 0.588f, 0.208f));
            cta.RegisterCallback<PointerUpEvent>(_ => cta.style.backgroundColor = _claimHover ? gold : goldDeep);
            mid.Add(cta);

            content.Add(mid);

            card.Add(content);
            overlay.Add(card);
            _root.Add(overlay);

            // El nombre ya está en el panel: se mide con la fuente real del tema
            // y se encoge lo justo. Si ni al mínimo entra en una línea, envuelve
            // en dos (la cinta admite 56 px de alto útil).
            if (!string.IsNullOrEmpty(reward.name))
            {
                Vector2 measured = name.MeasureTextSize(
                    reward.name,
                    0f, VisualElement.MeasureMode.Undefined,
                    0f, VisualElement.MeasureMode.Undefined);
                if (measured.x > ribbonTextWidth && measured.x > 0f)
                {
                    float fitted = Mathf.Floor(20f * ribbonTextWidth / measured.x * 2f) / 2f;
                    name.style.fontSize = Mathf.Max(12.5f, fitted);
                }
            }

            _claimOverlay = overlay;
            _claimCard = card;
            _claimDetails = details;
            _claimSparkles = footer;
            _claimStart = Time.realtimeSinceStartup;
            _claimAnimating = true;

            TickClaimOverlay();
            _claimTicker = overlay.schedule.Execute(TickClaimOverlay).Every(16);
            // Foco para que Escape/Enter también cierren, sin depender del mouse.
            overlay.schedule.Execute(() =>
            {
                if (_claimOverlay == overlay) overlay.Focus();
            }).StartingIn(20);
        }

        /// <summary>
        /// Corta la espera y entra en la salida. La usan el botón, un clic en
        /// cualquier parte del overlay y Escape/Enter.
        /// </summary>
        private void DismissClaimOverlay()
        {
            if (_claimOverlay == null || _claimDismissRequested) return;

            float holdEnd = ClaimInTime + ClaimHoldTime;
            float now = Time.realtimeSinceStartup;
            // Un clic accidental justo al cobrar no debe saltar la animación.
            if (now - _claimStart < 0.5f) return;

            _claimDismissRequested = true;
            if (now - _claimStart < holdEnd) _claimStart = now - holdEnd;
        }

        private static void SetBorder(VisualElement el, float width, Color color)
        {
            el.style.borderTopWidth = width;
            el.style.borderBottomWidth = width;
            el.style.borderLeftWidth = width;
            el.style.borderRightWidth = width;
            el.style.borderTopColor = color;
            el.style.borderBottomColor = color;
            el.style.borderLeftColor = color;
            el.style.borderRightColor = color;
        }

        private static void SetRadius(VisualElement el, float radius)
        {
            el.style.borderTopLeftRadius = radius;
            el.style.borderTopRightRadius = radius;
            el.style.borderBottomLeftRadius = radius;
            el.style.borderBottomRightRadius = radius;
        }

        private void TickClaimOverlay()
        {
            if (_claimOverlay == null)
            {
                _claimTicker?.Pause();
                _claimTicker = null;
                _claimAnimating = false;
                return;
            }

            // Con el puntero encima se congela el reloj: el overlay espera a que
            // termines de leer en vez de cerrarse solo. Va con tiempo sin escalar
            // porque el menú corre con timeScale 0.
            float now = Time.realtimeSinceStartup;
            if (_claimHover && !_claimDismissRequested && now - _claimStart > ClaimInTime + 0.1f)
            {
                _claimStart += Time.unscaledDeltaTime;
            }

            float t = now - _claimStart;
            float holdEnd = ClaimInTime + ClaimHoldTime;
            float total = holdEnd + ClaimOutTime;

            float bgAlpha, cardAlpha, cardScale, detailsY;

            if (t < holdEnd)
            {
                // Entrada: fondo con fundido cúbico, tarjeta con rebote y textos subiendo.
                float fade = Mathf.Clamp01(t / 0.30f);
                bgAlpha = 0.88f * (1f - Mathf.Pow(1f - fade, 3f));

                float u = Mathf.Clamp01(t / ClaimInTime);
                float c1 = 1.70158f, c3 = c1 + 1f;
                float back = 1f + c3 * Mathf.Pow(u - 1f, 3f) + c1 * Mathf.Pow(u - 1f, 2f);
                cardScale = Mathf.Lerp(0.45f, 1f, back);
                cardAlpha = Mathf.Clamp01(t / 0.22f);

                float du = Mathf.Clamp01((t - 0.10f) / 0.50f);
                detailsY = Mathf.Lerp(12f, 0f, 1f - Mathf.Pow(1f - du, 3f));
            }
            else
            {
                // Salida: fundido del conjunto con ligera contracción.
                float v = Mathf.Clamp01((t - holdEnd) / ClaimOutTime);
                float eased = 1f - Mathf.Pow(1f - v, 3f);
                bgAlpha = 0.88f * (1f - eased);
                cardAlpha = 1f - v;
                cardScale = Mathf.Lerp(1f, 0.94f, eased);
                detailsY = 0f;
            }

            _claimOverlay.style.backgroundColor = new Color(0.008f, 0.016f, 0.04f, bgAlpha);
            _claimCard.style.opacity = cardAlpha;
            _claimCard.style.scale = new Scale(new Vector2(cardScale * _claimFitScale, cardScale * _claimFitScale));
            _claimDetails.style.translate = new Translate(new Length(0f, LengthUnit.Pixel), new Length(detailsY, LengthUnit.Pixel));

            if (_claimEmblem != null)
            {
                float pulse = 1f + 0.035f * Mathf.Sin(t * 3.2f);
                _claimEmblem.style.scale = new Scale(new Vector2(pulse, pulse));
            }

            if (_claimSparkles != null)
            {
                bool sparkling = t > 0.45f && t < holdEnd;
                for (int i = 0; i < _claimSparkles.childCount; i++)
                {
                    var child = _claimSparkles[i];
                    if (child is Label) continue; // el texto de nivel no titila
                    float phase = 0.5f + 0.5f * Mathf.Sin((t - 0.45f) * 6f + i * 1.9f);
                    child.style.opacity = sparkling ? 0.45f + 0.55f * phase : 0.35f;
                }
            }

            if (t >= total) FinishClaimOverlay();
        }

        private void FinishClaimOverlay()
        {
            _claimTicker?.Pause();
            _claimTicker = null;
            _claimOverlay?.RemoveFromHierarchy();
            _claimOverlay = null;
            _claimCard = null;
            _claimDetails = null;
            _claimSparkles = null;
            _claimEmblem = null;
            _claimAnimating = false;
            _claimHover = false;
            _claimDismissRequested = false;
            _claimFitScale = 1f;

            string title = _claimToastTitle;
            string text = _claimToastDetail;
            _claimToastTitle = null;
            _claimToastDetail = null;
            if (!string.IsNullOrEmpty(title)) _onToast?.Invoke(title, text);
        }

        // ── Modal de compra: precio y cobro vía servidor + Surface ─────
        //
        // Flujo real: GET → precio vigente, propiedad y saldo de la cuenta;
        // POST → el servidor descuenta los Tides y devuelve el nuevo saldo.
        // Sin sesión no se compra: el pie del modal trae su propio login.

        private void OnPremiumClicked()
        {
            if (HasPremium) return;
            OpenBuyView();
        }

        private void OpenBuyView()
        {
            if (_buyView == null) return;
            WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
            _buyCloseHandle?.Pause();
            _buyCloseHandle = null;
            _buyView.RemoveFromClassList("hidden");
            SetBuyError("");
            _buyBusy = false;
            RefreshBuyView();
            StartBuyAnimation();
            TrySyncSeasonPass();
        }

        /// <param name="playSound">false al cerrar el modal completo o al destruirlo.</param>
        private void CloseBuyView(bool playSound = true)
        {
            _buyCloseHandle?.Pause();
            _buyCloseHandle = null;
            _buyAnimTicker?.Pause();
            _buyAnimTicker = null;
            if (_buyRoutine != null)
            {
                StopCoroutine(_buyRoutine);
                _buyRoutine = null;
            }
            _buyBusy = false;
            if (_buyView == null || _buyView.ClassListContains("hidden")) return;
            if (playSound) WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
            _buyView.AddToClassList("hidden");
        }

        private void StartBuyAnimation()
        {
            _buyAnimTicker?.Pause();
            _buyAnimStart = Time.realtimeSinceStartup;
            if (_buyView != null) _buyView.style.opacity = 0f;
            if (_buyWindow != null) _buyWindow.style.scale = new Scale(new Vector2(0.94f, 0.94f));
            if (_buyView == null) return;
            _buyAnimTicker = _buyView.schedule.Execute(TickBuyAnimation).Every(16);
        }

        private void TickBuyAnimation()
        {
            if (_buyView == null) return;
            float t = (Time.realtimeSinceStartup - _buyAnimStart) / BuyInTime;
            bool last = t >= 1f;
            if (last) t = 1f;
            float e = 1f - Mathf.Pow(1f - t, 3f);

            _buyView.style.opacity = e;
            if (_buyWindow != null)
            {
                float s = Mathf.Lerp(0.94f, 1f, e);
                _buyWindow.style.scale = new Scale(new Vector2(s, s));
            }

            if (last)
            {
                _buyAnimTicker?.Pause();
                _buyAnimTicker = null;
            }
        }

        /// <summary>Pinta sesión, saldo, precio y estado de los botones.</summary>
        private void RefreshBuyView()
        {
            var svc = WilderGambit.Services.SurfaceService.Instance;
            bool logged = svc != null && svc.IsLoggedIn;

            if (_buyPrice != null) _buyPrice.text = $"💧 {_buyPriceTides:N0} Tides";

            if (_buyAccount != null)
            {
                _buyAccount.text = logged
                    ? $"Conectado como {svc.SavedUsername} · el cobro se hace en tu cuenta de Surface."
                    : "Inicia sesión con Surface para comprar el Gambito Real con Tides.";
            }

            if (_buyBalance != null)
            {
                float tides = 0f;
                if (logged && svc.CurrentUser != null) tides = svc.CurrentUser.tides;
                else if (!logged) tides = PlayerPrefs.GetInt("PlayerTides", 0);
                _buyBalance.text = logged ? $"💧 {tides:N0} Tides" : "";
                _buyBalance.style.display = logged ? DisplayStyle.Flex : DisplayStyle.None;
            }

            if (_buyLoginRow != null)
                _buyLoginRow.style.display = logged ? DisplayStyle.None : DisplayStyle.Flex;

            if (_btnBuyConfirm != null)
            {
                bool owned = HasPremium;
                _btnBuyConfirm.text = owned
                    ? "✓ GAMBITO REAL ACTIVO"
                    : logged ? $"PAGAR 💧 {_buyPriceTides:N0} TIDES" : "INICIA SESIÓN PARA COMPRAR";
                _btnBuyConfirm.SetEnabled(!owned && logged && !_buyBusy);
            }

            if (_btnBuyLogin != null) _btnBuyLogin.SetEnabled(!_buyBusy);
        }

        private void SetBuyError(string message)
        {
            if (_buyError == null) return;
            _buyError.text = message ?? "";
            _buyError.style.display = string.IsNullOrEmpty(message) ? DisplayStyle.None : DisplayStyle.Flex;
        }

        /// <summary>Pide estado al servidor si hay sesión y no se acaba de pedir.</summary>
        private void TrySyncSeasonPass()
        {
            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc == null || !svc.IsLoggedIn) return;
            if (Time.realtimeSinceStartup - _buyLastSyncAt < 30f) return;
            StartBuyRoutine(SyncSeasonPassStatus());
        }

        private IEnumerator SyncSeasonPassStatus()
        {
            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc == null || !svc.IsLoggedIn) yield break;

            _buyLastSyncAt = Time.realtimeSinceStartup;

            // Sin usuario en memoria (token guardado sin validar aún): se
            // reconstruye antes de pedir el estado, para tener saldo real.
            if (svc.CurrentUser == null)
            {
                bool bootstrapped = false;
                yield return svc.TryAutoLoginAsync(_ => bootstrapped = true, () => bootstrapped = false);
                if (!bootstrapped) yield break;
            }

            SurfaceUser.SeasonPassStatusResponse resp = null;
            string error = null;

            yield return svc.GetSeasonPassStatusAsync(
                r => resp = r,
                e => error = e);

            if (resp == null || !resp.success)
            {
                if (_buyView != null && !_buyView.ClassListContains("hidden"))
                    SetBuyError(error ?? "No se pudo consultar el pase con el servidor.");
                yield break;
            }

            if (resp.priceTides > 0) _buyPriceTides = resp.priceTides;

            // Propiedad real en el servidor: manda sobre la marca local.
            // Así las activaciones de prueba antiguas (hechas cuando el pase
            // se activaba sin pagar) se revocan solas al sincronizar.
            if (resp.owned != HasPremium)
            {
                PlayerPrefs.SetInt(KeyPremium, resp.owned ? 1 : 0);
                PlayerPrefs.Save();
                GambitProgress.NotifyChanged();
                Refresh();
                if (!resp.owned)
                    _onToast?.Invoke("Gambito Real verificado",
                        "Aún no está activo en tu cuenta de Surface · actívalo desde el pase");
            }

            RefreshBuyView();
        }

        private void OnBuyConfirm()
        {
            if (_buyBusy || HasPremium) return;

            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc == null || !svc.IsLoggedIn)
            {
                SetBuyError("Inicia sesión con Surface para pagar con Tides.");
                return;
            }

            // El checkout global muestra la revisión, el saldo y los topes.
            // El cobro lo sigue resolviendo el endpoint del pase, que además
            // deja la ventaja activa en el servidor: así nunca se cobra dos veces.
            _buyBusy = true;
            RefreshBuyView();

            WilderGambit.Services.SurfaceCheckoutBridge.BuySeasonPass(
                _buyPriceTides,
                "Gambito Real",
                "Pase de Temporada · desbloquea la vía real completa",
                result =>
                {
                    _buyBusy = false;

                    if (result.cancelled)
                    {
                        RefreshBuyView();
                        return;
                    }

                    if (!result.success)
                    {
                        SetBuyError(string.IsNullOrEmpty(result.message)
                            ? "No se pudo completar el pago."
                            : result.message);
                        WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
                        RefreshBuyView();
                        return;
                    }

                    // Cobro aceptado por el servidor: la vía real queda activa.
                    PlayerPrefs.SetInt(KeyPremium, 1);
                    PlayerPrefs.SetInt("PlayerTides", Mathf.Max(0, Mathf.RoundToInt((float)result.newBalance)));
                    PlayerPrefs.Save();
                    _buyLastSyncAt = Time.realtimeSinceStartup;

                    RefreshBuyView();
                    WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
                    GambitProgress.NotifyChanged();
                    Refresh();

                    _onToast?.Invoke(
                        "Gambito Real desbloqueado",
                        result.code == "ALREADY_OWNED"
                            ? "Ya era tuyo en Surface · toda la vía real es reclamable"
                            : $"💧 {result.price:N0} Tides descontados de tu cuenta · toda la vía real es reclamable");

                    // Un momento para leer el comprobante y volver al pase.
                    _buyCloseHandle = _buyView.schedule.Execute(() => CloseBuyView()).StartingIn(1500);
                });
        }

        private void OnBuyLogin()
        {
            if (_buyBusy) return;

            var svc = WilderGambit.Services.SurfaceService.Instance;
            if (svc == null)
            {
                SetBuyError("Surface no está disponible ahora.");
                return;
            }

            string user = _buyUser?.value?.Trim() ?? "";
            string pass = _buyPass?.value ?? "";
            if (string.IsNullOrEmpty(user)) { SetBuyError("Ingresa tu usuario de Surface."); return; }
            if (string.IsNullOrEmpty(pass)) { SetBuyError("Ingresa tu contraseña de Surface."); return; }

            StartBuyRoutine(DoBuyLogin(user, pass));
        }

        private IEnumerator DoBuyLogin(string user, string pass)
        {
            _buyBusy = true;
            SetBuyError("");
            RefreshBuyView();
            if (_buyAccount != null) _buyAccount.text = "Conectando con Surface…";

            SurfaceUser loggedUser = null;
            string error = null;
            yield return WilderGambit.Services.SurfaceService.Instance.LoginAsync(
                user, pass,
                u => loggedUser = u,
                e => error = e);

            _buyBusy = false;

            if (loggedUser == null || !string.IsNullOrEmpty(error))
            {
                SetBuyError(error ?? "No se pudo iniciar sesión.");
                WilderGambit.Audio.MusicManager.Instance?.PlayBackSound();
                RefreshBuyView();
                yield break;
            }

            WilderGambit.Audio.MusicManager.Instance?.PlayClickSound();
            RefreshBuyView();
            yield return SyncSeasonPassStatus();
        }

        private void OnBuyFieldKey(KeyDownEvent evt)
        {
            if (evt.keyCode != KeyCode.Return && evt.keyCode != KeyCode.KeypadEnter) return;
            OnBuyLogin();
            evt.StopPropagation();
        }

        private void StartBuyRoutine(IEnumerator routine)
        {
            if (_buyRoutine != null) StopCoroutine(_buyRoutine);
            _buyBusy = true;
            RefreshBuyView();
            _buyRoutine = StartCoroutine(BuyRoutineWrapper(routine));
        }

        private IEnumerator BuyRoutineWrapper(IEnumerator routine)
        {
            yield return routine;
            _buyRoutine = null;
            _buyBusy = false;
            RefreshBuyView();
        }

        // ── Limpieza de temporada (editor / cambio de temporada) ────────

        public static void DebugReset()
        {
            PlayerPrefs.DeleteKey(SeasonProgress.Key);
            PlayerPrefs.DeleteKey(KeyPremium);
            for (int i = 1; i <= TierCount; i++)
            {
                PlayerPrefs.DeleteKey(ClaimKey(KeyClaimBasic, i));
                PlayerPrefs.DeleteKey(ClaimKey(KeyClaimPremium, i));
            }
            PlayerPrefs.Save();
            GambitProgress.NotifyChanged();
        }
    }
}
