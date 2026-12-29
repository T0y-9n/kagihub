// Words people often build passwords from, written for Key-Vault by hand (not copied from any published
// password list, so it needs no attribution). Lower case letters only: case, leet and reversal are folded by
// passwordQuality.ts, and digits, years and keyboard walks (qwerty, 1qaz) are found as their own patterns, so they are not listed.
// Words under four letters are dropped: they turn up by chance in random strings. Keep it short: every word here costs the same log2(size) bits, so a longer list makes each word dearer.
export const COMMON_PASSWORD_WORDS: readonly string[] = Object.freeze((
  // Sign-in words and placeholders.
  'password passwd pass passcode secret login logon admin administrator root user guest test tester demo '
  + 'default changeme letmein welcome hello access master system server temp temporary private public '
  + 'azerty iloveyou loveyou trustno whatever nothing unknown account security secure '
  // Feelings, pets and things people love.
  + 'love lover lovely angel baby babygirl honey sweet sweetie sweetheart darling princess prince queen king '
  + 'monkey dragon tiger lion bear wolf eagle shark panda kitty kitten puppy doggy cat dog horse bunny '
  + 'sunshine flower rose lily daisy cherry apple banana orange lemon peach chocolate cookie candy sugar '
  + 'summer winter spring autumn rainbow star stars moon sun sky ocean river forest snow happy smile '
  + 'freedom peace magic dream dreams heaven hell devil ghost shadow killer ninja pirate hunter '
  // Sports, games and screen names.
  + 'football soccer baseball basketball hockey tennis golf rugby cricket racing runner '
  + 'superman batman spiderman ironman starwars pokemon pikachu mario zelda minecraft fortnite naruto '
  + 'gundam doraemon totoro sakura hello kitty anime manga gamer player matrix hacker cyber '
  // Brands and places.
  + 'google apple samsung iphone android windows microsoft facebook twitter youtube amazon netflix '
  + 'yahoo gmail hotmail outlook steam discord tiktok instagram line docomo softbank rakuten '
  + 'tokyo osaka kyoto nagoya yokohama sapporo fukuoka okinawa japan nippon london paris berlin '
  + 'newyork america canada china korea india brazil mexico '
  // Months and days.
  + 'january february march april may june july august september october november december '
  + 'monday tuesday wednesday thursday friday saturday sunday '
  // Japanese words often typed in romaji.
  + 'aishiteru daisuki suki himitsu kawaii arigato arigatou sayonara konnichiwa ohayo genki '
  + 'neko inu sakana tamago gohan ramen sushi tanaka suzuki sato takahashi watanabe yamamoto '
  + 'nakamura kobayashi kato yoshida yamada sasaki matsumoto inoue kimura hayashi shimizu '
  // Given names.
  + 'michael jennifer daniel jessica david sarah james robert john mary linda william thomas '
  + 'charlie andrew joshua jordan taylor ashley amanda nicole michelle hannah anna emma olivia '
  + 'hiroshi takashi yuki yuko akira kenji haruka yui aoi ren sora hina riku kaito '
  // Plain English words often seen in passwords.
  + 'computer internet network office company money cash bank family friend friends mother father '
  + 'mommy daddy sister brother school student teacher doctor music guitar piano rock metal '
  + 'blue black white green yellow purple silver golden gold diamond crystal power energy '
  + 'jesus christ god lucky winner champion legend hero alpha omega phoenix thunder storm '
  + 'coffee pizza burger beer whisky party girl boy man woman lady boss chief captain'
).split(' ').filter(word => word.length >= 4))
