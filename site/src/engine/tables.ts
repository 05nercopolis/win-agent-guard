// Data tables mirrored from ../../../src/*.rs. engine.test.ts fails if they drift from the Rust source.

// shell_deny.rs
export const SINGLE_DANGER_TOKENS: readonly string[] = [
  'diskpart', 'bcdedit', 'set-mppreference', 'add-mppreference', 'invoke-expression', 'schtasks',
  'regsvr32', 'mshta', 'rundll32',
];

export const SUBSTRING_DANGER_TOKENS: readonly string[] = [
  'downloadstring', 'downloadfile', 'downloaddata',
];

export const DANGER_TOKEN_PREFIXES: readonly string[] = [
  'disable-',
];

// open_target.rs
export const ALLOWED_KNOWN_FOLDERS: readonly string[] = [
  'downloads', 'documents', 'desktop', 'pictures', 'videos', 'music',
];

export const KNOWN_APP_ALIASES: readonly string[] = [
  'helium', 'spotify', 'notepad', 'explorer', 'edge', 'msedge', 'chrome', 'brave', 'firefox',
  'calculator', 'calc', 'settings', 'terminal', 'powershell', 'pwsh', 'cmd', 'vscode', 'code',
  'paint', 'mspaint', 'word', 'winword', 'excel', 'powerpoint', 'powerpnt', 'outlook',
  'thunderbird', 'teams', 'slack', 'discord', 'whatsapp', 'telegram', 'vlc', 'task manager',
  'control panel', 'snipping tool', 'clock', 'calendar', 'photos', 'store', 'obsidian', 'notion',
  'onenote', 'zoom', 'obs', 'steam', 'cursor', 'zed',
];

export const DENIED_LOLBIN_STEMS: readonly string[] = [
  'mshta', 'wscript', 'cscript', 'rundll32', 'regsvr32', 'msiexec', 'certutil', 'bitsadmin',
  'forfiles', 'pcalua',
];

export const DENIED_SCRIPT_EXTS: readonly string[] = [
  'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'lnk',
  'url', 'scr', 'com', 'cpl', 'pif', 'reg', 'inf', 'jar', 'dll', 'ocx', 'sys', 'drv',
  'application', 'appref-ms',
];

export const DENIED_INSTALLER_EXTS: readonly string[] = [
  'msi', 'msp', 'mst', 'msix', 'appx',
];

// terms.rs
export const HARD_BLOCKS: readonly string[] = [
  'disable defender', 'disable antivirus', 'format c:', 'rm -rf /',
];

export const CRED_TERMS: readonly string[] = [
  'password', 'passcode', 'credential', 'credentials', 'api key', 'secret key', 'seed phrase',
  'otp', '2fa', 'पासवर्ड', 'ओटीपी',
];

export const PAY_TERMS: readonly string[] = [
  'pay', 'payment', 'purchase', 'buy now', 'checkout', 'place order', 'wire transfer',
  'transfer funds', 'भुगतान', 'पेमेंट', 'पे करो', 'bhugtan', 'payment karo', 'pay karo',
];

export const DELETE_TERMS: readonly string[] = [
  'delete', 'erase', 'wipe', 'destroy', 'empty trash', 'permanently delete', 'हटाएं', 'हटाओ',
  'डिलीट', 'hatao', 'mita do', 'mitao',
];

export const REMOVE_DESTRUCTIVE: readonly string[] = [
  'remove account', 'remove file', 'remove all', 'remove permanently', 'remove key',
];

export const CMD_TERMS: readonly string[] = [
  'run command', 'execute', 'powershell', 'cmd.exe', 'bash', 'sudo', 'terminal',
];

export const INSTALL_TERMS: readonly string[] = [
  'install', 'add extension', 'grant permission', 'allow access', 'इंस्टॉल', 'अनुमति',
];

export const SEND_TERMS: readonly string[] = [
  'send', 'submit', 'publish', 'reply all', 'send email', 'send message', 'भेजें', 'भेजो',
  'भेजना', 'bhejo', 'bhej do',
];

export const MSG_TERMS: readonly string[] = [
  'reply', 'post', 'send', 'भेजें', 'भेजो', 'भेजना', 'bhejo', 'bhej do',
];

export const UNSAVED_TERMS: readonly string[] = [
  "don't save", 'dont save', 'unsaved', 'close without saving', 'discard changes',
];

// confusables.rs
/** [source characters, skeleton] pairs, generated from `map_uts39_confusable`. */
export const CONFUSABLES: readonly (readonly [string, string])[] = [
  ['Ææ', 'ae'],
  ['Œœ', 'oe'],
  ['ßẞ', 'ss'],
  ['Ĳĳ', 'ij'],
  ['АаΑαᎪᴀɑɒɐ', 'a'],
  ['ВвΒβᏏᏴʙɓƀƂƃ', 'b'],
  ['СсϹϲҪҫᏟᴄƈȼ', 'c'],
  ['ԀԁᎠՁᴅĐđƉɖɗð', 'd'],
  ['ЕеЁёЄєҼҽҾҿΕεᎬեᴇəɛɇ', 'e'],
  ['Ғғꜰƒ', 'f'],
  ['ɡɢᏀցՑɠǥ', 'g'],
  ['НнҺһΗηᎻհՀʜĦħɦ', 'h'],
  ['ІіЇїӀӏΙιıᎥɪɩ', 'i'],
  ['ЈјᏧᴊʝ', 'j'],
  ['КкҚқҜҝΚκϰᏦᴋƙ', 'k'],
  ['ᏞԼʟŁłɭɫƚ', 'l'],
  ['МмΜμᎷᴍɱ', 'm'],
  ['ΝᏄոɴɲɳƞ', 'n'],
  ['ОоӨөΟοᎤօՕᴏØøɵ', 'o'],
  ['РрҎҏΡρϱᏢքՔᴘƥ', 'p'],
  ['ԚԛգԳդԴꞯʠ', 'q'],
  ['ГгᎡʀɾɽ', 'r'],
  ['ЅѕſᏕՏꜱʂ', 's'],
  ['ТтҬҭΤτᎢᴛŦŧʈƭ', 't'],
  ['սՍᴜʊʉ', 'u'],
  ['νѴѵᏙվᴠʋ', 'v'],
  ['ԜԝᎳաᴡ', 'w'],
  ['ХхҲҳӼӽΧχ', 'x'],
  ['УуҮүҰұΥυʏƴ', 'y'],
  ['ΖζᏃᴢʐʑƶ', 'z'],
  ['\u2018\u2019\u02BC', "'"],
  ['\u201C\u201D', '"'],
  ['\u2010\u2011\u2012\u2013\u2014\u2015\u2212', '-'],
];
