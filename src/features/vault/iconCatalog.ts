/**
 * The line icons a person can choose for a group or a login.
 *
 * The guessed icon (entryIcon.ts) reads only the title and the URL, so it can never know that a
 * plain "office machine" is a NAS or that a group holds a resident's paperwork. The person who knows
 * chooses here. The stored value is the stable `id` below (kebab-case of the lucide name): never
 * rename an id, because a vault on another device keeps the old one. An id this build does not
 * know falls back to the guessed icon instead of failing.
 *
 * Labels and search words are Japanese first, because the person searches in Japanese; the English
 * name is searchable too. Brand logos are deliberately absent (lucide v1 removed them, and a brand
 * mark would be read as an endorsement).
 */
import { t } from '../../i18n/translate.ts'
import {
  Accessibility, AlarmClock, Ambulance, Anchor, Apple, Archive, Armchair, AtSign, Award, BadgeCheck, Bandage,
  Banknote, Bath, Bed, Beer, Bell, Bike, Bird, Blocks, BookMarked, BookOpen, Bookmark, Bot, Box, Brain, Briefcase,
  Brush, Bug, Building, Building2, Bus, Cable, Cake, Calculator, CalendarDays, Camera, Car, Castle, Cat, ChartLine,
  Church, CirclePlay, ClipboardList, Clock, Cloud, CloudCog, CloudRain, CodeXml, Coffee, Coins, Construction,
  Contact, Container, Cpu, CreditCard, Crown, Database, Dice5, Dog, Droplet, Dumbbell, Ear, Earth, Eye, Factory,
  Feather, FileCheck, FileSpreadsheet, FileText, Film, Fingerprint, Fish, Flag, Flame, Flower2, Folder, FolderLock,
  Footprints, Fuel, Gamepad2, Gavel, Gem, Gift, GitBranch, Glasses, Globe, GraduationCap, Guitar, Hammer, Hand,
  HandCoins, HandHeart, HardDrive, HardHat, Hash, Headphones, Heart, HeartHandshake, HeartPulse, Hospital, Hotel,
  House, IdCard, Image, Inbox, JapaneseYen, Joystick, Key, KeyRound, Keyboard, Landmark, Languages, Laptop, Layers,
  Leaf, Library, Lightbulb, Link, Lock, Mail, Mailbox, Map as MapIcon, MapPin, Medal, Megaphone, MessageCircle, MessagesSquare,
  Mic, Microwave, Monitor, Moon, Mountain, Music, Network, Newspaper, NotebookPen, Package, Palette, Paperclip,
  ParkingMeter, PawPrint, PenTool, Pencil, PersonStanding, Phone, PiggyBank, Pill, Pin, Pizza, Plane, Plug,
  Podcast, Presentation, Printer, Puzzle, QrCode, Rabbit, Radio, Receipt, Recycle, Refrigerator, Rocket, Router,
  Satellite, Scale, ScanFace, School, Send, Server, Settings, Shield, ShieldCheck, Ship, Shirt, ShoppingBag,
  ShoppingBasket, ShoppingCart, Signature, Siren, Smartphone, Smile, Snowflake, Sofa, Sparkles, Speaker, Sprout,
  SquareTerminal, Stamp, Star, Stethoscope, Store, Sun, Swords, Syringe, Tablet, Tag, Target, Tent, Thermometer,
  Ticket, Timer, Tractor, TrainFront, TreePine, TrendingUp, Trophy, Truck, Tv, Umbrella, User, UserCog, Users,
  Utensils, Vault, Video, Vote, Wallet, Wand, Warehouse, WashingMachine, Watch, Webcam, Wifi, Wind, Wine, Workflow,
  Wrench, Zap, type LucideIcon,
} from 'lucide-react'

export interface IconChoice {
  /** Stored in the vault. Stable forever. */
  id: string
  /** Shown to the person and used as the accessible name of the icon. */
  label: string
  /** Extra search words, space separated. */
  words: string
  Icon: LucideIcon
}

export interface IconGroup {
  name: string
  icons: IconChoice[]
}

const icon = (id: string, Icon: LucideIcon, label: string, words = ''): IconChoice => ({ id, Icon, label, words })

// i18n-data: labels, group names and Japanese search words. The picker shows them through t().
export const ICON_GROUPS: readonly IconGroup[] = [
  { name: '仕事・会社', icons: [
    icon('building-2', Building2, '会社', 'オフィス 事業所 法人 本社 company office'),
    icon('briefcase', Briefcase, '仕事', '業務 ビジネス 職場 work business'),
    icon('factory', Factory, '工場', '製造 作業所 factory'),
    icon('store', Store, '店', 'お店 店舗 販売 shop store'),
    icon('warehouse', Warehouse, '倉庫', '在庫 物流 warehouse'),
    icon('clipboard-list', ClipboardList, '業務の一覧', '手順 点検 チェック 記録 clipboard'),
    icon('file-text', FileText, '書類', '文書 ドキュメント 契約 document'),
    icon('file-spreadsheet', FileSpreadsheet, '表計算', 'エクセル 表 集計 spreadsheet'),
    icon('presentation', Presentation, '発表', '会議 研修 資料 presentation'),
    icon('calendar-days', CalendarDays, '予定', 'カレンダー 日程 シフト 予約 calendar'),
    icon('clock', Clock, '時計', '勤怠 打刻 時間 clock'),
    icon('stamp', Stamp, '印鑑', 'はんこ 押印 承認 stamp'),
    icon('signature', Signature, '署名', 'サイン 電子署名 契約 signature'),
    icon('printer', Printer, 'プリンター', '印刷 複合機 コピー printer'),
    icon('id-card', IdCard, '身分証', '社員証 カード 免許 マイナンバー id'),
    icon('badge-check', BadgeCheck, '資格', '認定 証明 合格 badge'),
    icon('contact', Contact, '名簿', '連絡先 取引先 顧客 contact'),
    icon('megaphone', Megaphone, '告知', '広報 宣伝 お知らせ 広告 marketing'),
    icon('chart-line', ChartLine, 'グラフ', '分析 統計 売上 実績 chart'),
  ] },
  { name: '人・福祉・医療', icons: [
    icon('users', Users, '人たち', '利用者 職員 スタッフ チーム 家族 users'),
    icon('user', User, '人', '個人 本人 アカウント user'),
    icon('user-cog', UserCog, '管理者', '管理 権限 admin'),
    icon('person-standing', PersonStanding, '立っている人', '利用者 本人 人 person'),
    icon('accessibility', Accessibility, 'バリアフリー', '障害福祉 福祉 障害 車いす 支援 accessibility'),
    icon('heart-handshake', HeartHandshake, '支援', '相談 支援 福祉 協力 support'),
    icon('hand-heart', HandHeart, '介護', '介護 ケア 寄り添い care'),
    icon('smile', Smile, '笑顔', '子ども 保育 気分 smile'),
    icon('heart-pulse', HeartPulse, '医療', '健康 心拍 バイタル health'),
    icon('stethoscope', Stethoscope, '診察', '病院 医師 クリニック 診療 doctor'),
    icon('hospital', Hospital, '病院', '医療機関 クリニック hospital'),
    icon('pill', Pill, '薬', 'くすり 薬局 服薬 pharmacy'),
    icon('syringe', Syringe, '注射', '予防接種 ワクチン vaccine'),
    icon('thermometer', Thermometer, '体温', '検温 熱 temperature'),
    icon('bandage', Bandage, '手当て', 'けが 救急箱 bandage'),
    icon('ambulance', Ambulance, '救急', '救急車 緊急 emergency'),
    icon('brain', Brain, '心', '精神 こころ 認知 brain'),
    icon('glasses', Glasses, '眼鏡', 'メガネ 視力 glasses'),
    icon('ear', Ear, '耳', '聴覚 補聴器 ear'),
    icon('hand', Hand, '手', '手話 てのひら hand'),
    icon('footprints', Footprints, '足あと', '散歩 歩行 リハビリ walk'),
  ] },
  { name: 'お金', icons: [
    icon('banknote', Banknote, 'お札', '現金 お金 給与 cash'),
    icon('japanese-yen', JapaneseYen, '円', 'お金 料金 価格 yen'),
    icon('coins', Coins, '小銭', '硬貨 ポイント coins'),
    icon('credit-card', CreditCard, 'カード', 'クレジットカード 決済 支払い card'),
    icon('wallet', Wallet, '財布', '電子マネー ウォレット 支払い wallet'),
    icon('piggy-bank', PiggyBank, '貯金', '預金 積立 savings'),
    icon('landmark', Landmark, '銀行', '銀行 金融 証券 公的機関 bank'),
    icon('receipt', Receipt, '領収書', 'レシート 請求書 経費 receipt'),
    icon('calculator', Calculator, '会計', '計算 経理 税金 確定申告 accounting'),
    icon('hand-coins', HandCoins, '給付', '給与 手当 支給 寄付 payment'),
    icon('trending-up', TrendingUp, '投資', '株 資産 運用 invest'),
  ] },
  { name: '買い物・配送', icons: [
    icon('shopping-cart', ShoppingCart, '買い物', 'ネットショップ 通販 カート shopping'),
    icon('shopping-bag', ShoppingBag, '買い物袋', 'ショッピング 服 bag'),
    icon('shopping-basket', ShoppingBasket, '食料品', 'スーパー 食品 basket'),
    icon('package', Package, '荷物', '配送 宅配 小包 package'),
    icon('truck', Truck, '配送', '運送 物流 トラック delivery'),
    icon('gift', Gift, '贈り物', 'プレゼント ギフト gift'),
    icon('tag', Tag, '値札', 'セール 価格 タグ tag'),
    icon('ticket', Ticket, 'チケット', '券 予約 イベント ticket'),
  ] },
  { name: '連絡・通信', icons: [
    icon('mail', Mail, 'メール', '電子メール 手紙 mail email'),
    icon('inbox', Inbox, '受信箱', '受信 届いた inbox'),
    icon('send', Send, '送信', '送る 発送 send'),
    icon('at-sign', AtSign, 'アドレス', 'メールアドレス アット at'),
    icon('mailbox', Mailbox, '郵便', '郵便受け ポスト post'),
    icon('message-circle', MessageCircle, 'チャット', 'メッセージ 会話 chat'),
    icon('messages-square', MessagesSquare, '連絡・SNS', 'グループ 掲示板 SNS messages'),
    icon('phone', Phone, '電話', '固定電話 通話 phone'),
    icon('smartphone', Smartphone, 'スマホ', '携帯 スマートフォン iPhone Android smartphone'),
    icon('video', Video, 'ビデオ会議', 'オンライン会議 映像 video'),
    icon('bell', Bell, '通知', 'お知らせ ベル notification'),
    icon('radio', Radio, '無線', 'ラジオ 放送 radio'),
    icon('podcast', Podcast, '配信', 'ポッドキャスト 放送 podcast'),
  ] },
  { name: 'ネットワーク・機械', icons: [
    icon('server', Server, 'サーバー', 'サーバ 機械 ホスト NAS server'),
    icon('database', Database, 'データベース', 'DB データ 記録 database'),
    icon('hard-drive', HardDrive, 'ディスク', 'NAS 保存 外付け 記憶 disk'),
    icon('router', Router, 'ルーター', '回線 ネットワーク router'),
    icon('wifi', Wifi, 'Wi-Fi', '無線LAN ワイファイ wifi'),
    icon('network', Network, 'ネットワーク', 'LAN 社内網 回線 network'),
    icon('globe', Globe, 'インターネット', 'ウェブ サイト web'),
    icon('earth', Earth, '世界', '海外 国際 地球 world'),
    icon('cloud', Cloud, 'クラウド', 'オンライン保存 cloud'),
    icon('cloud-cog', CloudCog, 'クラウドの設定', 'クラウド 管理 cloud settings'),
    icon('cpu', Cpu, 'CPU', '計算機 チップ 機械 cpu'),
    icon('monitor', Monitor, 'パソコン', 'PC デスクトップ 画面 computer'),
    icon('laptop', Laptop, 'ノートパソコン', 'ノートPC laptop'),
    icon('tablet', Tablet, 'タブレット', 'iPad 端末 tablet'),
    icon('watch', Watch, '腕時計', 'スマートウォッチ watch'),
    icon('keyboard', Keyboard, 'キーボード', '入力 keyboard'),
    icon('cable', Cable, 'ケーブル', '配線 接続 cable'),
    icon('plug', Plug, 'コンセント', '電源 接続 plug'),
    icon('satellite', Satellite, '衛星', '衛星回線 GPS satellite'),
    icon('webcam', Webcam, 'カメラ（PC）', 'ウェブカメラ 見守り webcam'),
    icon('camera', Camera, 'カメラ', '写真 防犯カメラ camera'),
    icon('speaker', Speaker, 'スピーカー', '音 オーディオ speaker'),
  ] },
  { name: '開発・道具', icons: [
    icon('code-xml', CodeXml, '開発', 'プログラム コード 開発 code'),
    icon('square-terminal', SquareTerminal, 'ターミナル', 'コマンド SSH シェル terminal'),
    icon('git-branch', GitBranch, 'Git', 'リポジトリ バージョン管理 git'),
    icon('bug', Bug, '不具合', 'バグ 検査 bug'),
    icon('bot', Bot, 'AI', 'ロボット 自動 チャットボット bot'),
    icon('sparkles', Sparkles, 'AI（きらきら）', '生成 AI 新しい sparkles'),
    icon('puzzle', Puzzle, '拡張機能', 'プラグイン アドオン extension'),
    icon('wrench', Wrench, '工具', '修理 保守 メンテナンス tool'),
    icon('hammer', Hammer, '金づち', '工事 修繕 hammer'),
    icon('settings', Settings, '設定', '歯車 管理 settings'),
    icon('workflow', Workflow, '流れ', 'ワークフロー 自動化 手順 workflow'),
    icon('blocks', Blocks, '部品', 'ブロック モジュール blocks'),
    icon('container', Container, 'コンテナ', 'Docker 仮想 container'),
    icon('layers', Layers, '重なり', 'レイヤー 階層 layers'),
    icon('link', Link, 'リンク', '連携 URL 接続 link'),
    icon('qr-code', QrCode, 'QRコード', 'コード 読み取り qr'),
  ] },
  { name: '安全・鍵', icons: [
    icon('key-round', KeyRound, '鍵', 'キー パスワード ログイン key'),
    icon('key', Key, '鍵（古い形）', 'キー 合鍵 key'),
    icon('lock', Lock, '錠', 'ロック 施錠 lock'),
    icon('vault', Vault, '金庫', 'セーフ 保管 vault'),
    icon('folder-lock', FolderLock, '鍵付きフォルダ', '秘密 機密 private'),
    icon('shield', Shield, '盾', '守り セキュリティ shield'),
    icon('shield-check', ShieldCheck, '安全', '保護 認証 セキュリティ secure'),
    icon('fingerprint', Fingerprint, '指紋', '生体認証 fingerprint'),
    icon('scan-face', ScanFace, '顔認証', '顔 生体認証 face'),
    icon('eye', Eye, '見守り', '監視 閲覧 eye'),
    icon('siren', Siren, '警報', '防犯 警備 緊急 alarm'),
  ] },
  { name: '家・暮らし', icons: [
    icon('house', House, '家', '自宅 住まい グループホーム 住居 home'),
    icon('building', Building, '建物', 'マンション 施設 ビル building'),
    icon('hotel', Hotel, 'ホテル', '宿泊 旅館 hotel'),
    icon('bed', Bed, 'ベッド', '寝室 宿泊 睡眠 bed'),
    icon('bath', Bath, 'お風呂', '入浴 浴室 bath'),
    icon('sofa', Sofa, 'ソファ', '居間 リビング 家具 sofa'),
    icon('armchair', Armchair, '椅子', '家具 いす chair'),
    icon('washing-machine', WashingMachine, '洗濯機', '洗濯 家電 laundry'),
    icon('refrigerator', Refrigerator, '冷蔵庫', '家電 食品 fridge'),
    icon('microwave', Microwave, '電子レンジ', '家電 調理 microwave'),
    icon('tv', Tv, 'テレビ', '放送 動画 tv'),
    icon('utensils', Utensils, '食事', 'ごはん 料理 給食 food'),
    icon('coffee', Coffee, 'コーヒー', '喫茶 休憩 coffee'),
    icon('pizza', Pizza, '出前', 'デリバリー 食べ物 pizza'),
    icon('apple', Apple, '果物', '食べ物 りんご fruit'),
    icon('cake', Cake, 'ケーキ', '誕生日 お祝い cake'),
    icon('wine', Wine, 'ワイン', 'お酒 wine'),
    icon('beer', Beer, 'ビール', 'お酒 飲み会 beer'),
    icon('shirt', Shirt, '服', '衣類 洋服 clothes'),
    icon('zap', Zap, '電気', '電力 電気代 electricity'),
    icon('flame', Flame, 'ガス', '火 ガス代 gas'),
    icon('droplet', Droplet, '水道', '水 水道代 water'),
    icon('lightbulb', Lightbulb, '電球', '照明 アイデア light'),
    icon('recycle', Recycle, 'リサイクル', 'ごみ 資源 recycle'),
    icon('construction', Construction, '工事', '工事中 修繕 construction'),
    icon('hard-hat', HardHat, '作業', 'ヘルメット 現場 安全 worker'),
  ] },
  { name: '移動・旅行', icons: [
    icon('car', Car, '車', '自動車 送迎 駐車 car'),
    icon('bus', Bus, 'バス', '送迎 交通 bus'),
    icon('train-front', TrainFront, '電車', '鉄道 JR 交通 train'),
    icon('bike', Bike, '自転車', 'サイクル bike'),
    icon('plane', Plane, '飛行機', '航空 旅行 flight'),
    icon('ship', Ship, '船', 'フェリー 海 ship'),
    icon('fuel', Fuel, 'ガソリン', '給油 燃料 fuel'),
    icon('parking-meter', ParkingMeter, '駐車場', 'パーキング parking'),
    icon('map', MapIcon, '地図', 'マップ 道案内 map'),
    icon('map-pin', MapPin, '場所', '位置 住所 地点 pin'),
    icon('tent', Tent, 'キャンプ', 'アウトドア テント camp'),
    icon('mountain', Mountain, '山', '登山 自然 mountain'),
  ] },
  { name: '学び・趣味', icons: [
    icon('graduation-cap', GraduationCap, '学び', '学校 大学 卒業 研修 study'),
    icon('school', School, '学校', '学校 教室 school'),
    icon('book-open', BookOpen, '本', '読書 教材 book'),
    icon('book-marked', BookMarked, '手引き', 'マニュアル 参考書 manual'),
    icon('library', Library, '図書館', '本棚 資料 library'),
    icon('notebook-pen', NotebookPen, 'ノート', 'メモ 日誌 記録 notebook'),
    icon('newspaper', Newspaper, '新聞', 'ニュース 記事 news'),
    icon('languages', Languages, '語学', '翻訳 外国語 日本語 language'),
    icon('music', Music, '音楽', '曲 音 music'),
    icon('headphones', Headphones, 'ヘッドホン', '音楽 音声 headphones'),
    icon('mic', Mic, 'マイク', '録音 声 mic'),
    icon('guitar', Guitar, 'ギター', '楽器 演奏 guitar'),
    icon('film', Film, '映画', '動画 フィルム movie'),
    icon('circle-play', CirclePlay, '動画', '再生 配信 YouTube video'),
    icon('image', Image, '写真', '画像 アルバム photo'),
    icon('palette', Palette, '絵', 'デザイン 色 美術 art'),
    icon('pen-tool', PenTool, 'デザイン', 'イラスト 製図 design'),
    icon('brush', Brush, '筆', '書道 塗る brush'),
    icon('pencil', Pencil, '鉛筆', '書く 編集 pencil'),
    icon('feather', Feather, '羽根ペン', '文章 執筆 writing'),
    icon('gamepad-2', Gamepad2, 'ゲーム', 'ゲーム機 遊び game'),
    icon('joystick', Joystick, 'レバー', 'ゲーム アーケード joystick'),
    icon('dice-5', Dice5, 'さいころ', '遊び ボードゲーム dice'),
    icon('trophy', Trophy, 'トロフィー', '優勝 大会 trophy'),
    icon('medal', Medal, 'メダル', '表彰 賞 medal'),
    icon('award', Award, '賞', '表彰 受賞 award'),
    icon('dumbbell', Dumbbell, '運動', 'トレーニング ジム 筋トレ fitness'),
  ] },
  { name: '公共・社会', icons: [
    icon('scale', Scale, '法律', '裁判 弁護士 天秤 law'),
    icon('gavel', Gavel, '裁判', '判決 法律 court'),
    icon('file-check', FileCheck, '申請', '届出 許可 手続き application'),
    icon('vote', Vote, '投票', '選挙 vote'),
    icon('flag', Flag, '旗', '目印 目標 flag'),
    icon('church', Church, '教会', '式場 宗教 church'),
    icon('castle', Castle, '城', '観光 名所 castle'),
    icon('swords', Swords, '対戦', '競技 戦い battle'),
  ] },
  { name: '自然・生き物', icons: [
    icon('leaf', Leaf, '葉', '自然 植物 環境 leaf'),
    icon('sprout', Sprout, '芽', '農業 畑 成長 sprout'),
    icon('tree-pine', TreePine, '木', '森 林 自然 tree'),
    icon('flower-2', Flower2, '花', '園芸 フラワー flower'),
    icon('tractor', Tractor, '農業', 'トラクター 畑 farm'),
    icon('dog', Dog, '犬', 'ペット いぬ dog'),
    icon('cat', Cat, '猫', 'ペット ねこ cat'),
    icon('bird', Bird, '鳥', 'とり bird'),
    icon('fish', Fish, '魚', 'さかな 釣り fish'),
    icon('rabbit', Rabbit, 'うさぎ', 'ペット rabbit'),
    icon('paw-print', PawPrint, '動物', 'ペット 足あと 動物病院 pet'),
    icon('sun', Sun, '太陽', '晴れ 天気 sun'),
    icon('moon', Moon, '月', '夜 夜勤 moon'),
    icon('cloud-rain', CloudRain, '雨', '天気 雨 rain'),
    icon('snowflake', Snowflake, '雪', '冬 天気 snow'),
    icon('umbrella', Umbrella, '傘', '雨 保険 umbrella'),
    icon('wind', Wind, '風', '空調 天気 wind'),
  ] },
  { name: '印・その他', icons: [
    icon('star', Star, '星', 'お気に入り 大事 star'),
    icon('heart', Heart, 'ハート', '好き 大切 heart'),
    icon('bookmark', Bookmark, 'しおり', 'ブックマーク 保存 bookmark'),
    icon('folder', Folder, 'フォルダ', 'グループ まとめ folder'),
    icon('archive', Archive, '保管箱', 'アーカイブ 古い 保存 archive'),
    icon('box', Box, '箱', '入れ物 収納 box'),
    icon('paperclip', Paperclip, 'クリップ', '添付 資料 attachment'),
    icon('pin', Pin, 'ピン', '固定 留める pin'),
    icon('hash', Hash, '番号', 'ハッシュ 番号 タグ number'),
    icon('alarm-clock', AlarmClock, '目覚まし', 'アラーム 起床 alarm'),
    icon('timer', Timer, 'タイマー', '時間 計測 timer'),
    icon('target', Target, '目標', 'ねらい 的 target'),
    icon('rocket', Rocket, 'ロケット', '始める 立ち上げ launch'),
    icon('crown', Crown, '王冠', '特別 一番 owner crown'),
    icon('gem', Gem, '宝石', '大事 貴重 gem'),
    icon('anchor', Anchor, '錨', '港 固定 anchor'),
    icon('wand', Wand, '魔法の杖', '自動 魔法 magic'),
  ] },
]

const BY_ID = new Map(ICON_GROUPS.flatMap((group) => group.icons).map((choice) => [choice.id, choice]))

/** The choice stored under `id`, or undefined when this build does not know it. */
export function iconChoice(id: string | undefined): IconChoice | undefined {
  return id ? BY_ID.get(id) : undefined
}

/** Katakana to hiragana and lower case, so "さーばー", "サーバー" and "server" all find the same icon. */
function normalize(text: string): string {
  return text.normalize('NFKC').toLowerCase().replace(/[ァ-ヶ]/g, (char) => String.fromCharCode(char.charCodeAt(0) - 0x60))
}

/**
 * The groups that hold at least one icon matching every word of `query` (in its label, its search
 * words, its id or the group name). An empty query returns every group.
 */
export function searchIcons(query: string): IconGroup[] {
  const terms = normalize(query).split(/\s+/).filter(Boolean)
  if (terms.length === 0) return ICON_GROUPS.map((group) => ({ ...group, icons: [...group.icons] }))
  return ICON_GROUPS.map((group) => ({
    ...group,
    icons: group.icons.filter((choice) => {
      const haystack = normalize(`${choice.label} ${t(choice.label)} ${choice.words} ${choice.id} ${group.name} ${t(group.name)}`)
      return terms.every((term) => haystack.includes(term))
    }),
  })).filter((group) => group.icons.length > 0)
}
