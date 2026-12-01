(* Lab 6 - Hash functions and digital signatures - Wolfram Mathematica / Wolfram Cloud *)
(* The random values below are the ones used in the report.                        *)
(* To generate new ones, use the commented RandomPrime / RandomInteger lines.       *)

(* ===== The message m obtained in Lab 2 ===== *)
msg = "on a day nearly 4,000 years ago, in a town called menet khufubordering the thin ribbon of the nile, a master scribe sketched out thehieroglyphs that told the story of his lord's life— and in so doing heopened the recorded history of cryptology. his was not a system of secretwriting as the modern world knows it; he used no fully developed code of hieroglyphicsymbol substitutions. his inscription, carved about 1900 b.c. into theliving rock in the main chamber of the tomb of the noblemankhnumhotep ii, merely uses some unusual hieroglyphic symbols hereand there in place of the more ordinary ones. most occur in the last 20columns of the inscription's 222, in a section recording the monumentsthat khnumhotep had erected in the service of the pharaoh amenemhetii. the intention was not to make it hard to read the text. it was toimpart a dignity and authority to it, perhaps in the same way that agovernment proclamation will spell out \"in the year of our lord onethousand eight hundred and sixty three\" instead of just writing \"1863.\"the anonymous scribe may also have been demonstrating his knowledgefor posterity. thus the inscription was not secret writing, but itincorporated one of the essential elements of cryptography: a deliberatetransformation of the writing. it is the oldest text known to do so.the transformations occur in funerary formulas, in a hymn to thoth,in a chapter of the book of the dead, on the sarcophagus of the pharaohseti i, in royal titles displayed in luxor, on the architrave of the temple of luxor, on stele, inlaudatory biographic inscriptions. there is nothing meant to beconcealed in all this; indeed, many of the statements are repeated inordinary form right next to the altered ones. why, then, thetransformations? sometimes for essentially the same reason as inkhnumhotep's tomb: to impress the reader. occasionally for acalligraphic or decorative effect; rarely, to indicate a contemporarypronunciation; perhaps even for a deliberate archaism as a reactionagainst foreign influence.but many inscriptions are tinctured, for the first time, with thesecond essential for cryptology—secrecy. in a few cases, the secrecy wasintended to increase the mystery and hence the arcane magical powers ofcertain religious texts. but the secrecy in many more cases resulted fromthe understandable desire of the egyptians to have passersby read theirepitaphs and so confer upon the departed the blessings written therein.in egypt, with its concentration upon the afterlife, the number of theseinscriptions soon proliferated to such an extent that the attention andthe goodwill of visitors flagged. to revive their interest, the scribesdeliberately made the inscriptions a bit obscure. they introduced thecryptographic signs to catch the reader's eye, make him wonder, andtempt him into unriddling them — and so into reading the blessings. itwas a sort of madison avenue technique in the valley of the kings. butthe technique failed utterly. instead of interesting the readers, itevidently destroyed even the slightest desire to read the epitaphs, forsoon after the funerary cryptography was begun, it was abandoned.";
bytes = StringToByteArray[msg, "UTF-8"];
Length[bytes]

(* ===== Task 2: RSA signature with MD5 ===== *)
h = Hash[bytes, "MD5"]
Hash[bytes, "MD5", "HexString"]
h == 48063968680210870706232804483744523793   (* must be True: same hash as in the report *)
(* p = RandomPrime[{3*2^1534, 2^1536 - 1}]; q = RandomPrime[{3*2^1534, 2^1536 - 1}]; *)
p = 2107884851504582281827570654846120708814206394561171977157688938618856975699123887804627424208901603626797859843181998088846184842972399446653049017150582168947409839030137130530141574651372947111055883615175506684082569175029893425251987464047406828744547468497505449457771713968413350433946239817570539465198309767417742442995087309642187397170707722729270767899174723997827182072863451359236410958547662465294211572701198875862539861782416114938013967200830011;
q = 2075289054164805643219342211041501405265600444843579974472346554944754585054133445185347151463835454203841285402723866843396757071164038009996209762036978659995629255799251761468335296612380813952735676621890230059951594989360349213243046702532018335236566102246917381377987145913567003807004671866589567339448566347757407798577906746701391558168011490544649532187496240741547507146945306382270624417076468909360929366555295500658067587783605116875123299256095489;
{PrimeQ[p], PrimeQ[q]}
n = p*q
BitLength[n]
phi = (p - 1)*(q - 1)
e = 65537;
GCD[e, phi]
d = PowerMod[e, -1, phi]
s = PowerMod[h, d, n]            (* signature *)
PowerMod[s, e, n] == h           (* verification *)

(* ===== Task 3: ElGamal signature with MD4 ===== *)
pp = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039;
g = 2;
h4 = Hash[bytes, "MD4"]
Hash[bytes, "MD4", "HexString"]
h4 == 304866886301372750050712890101957478016   (* must be True *)
(* x = RandomInteger[{2, pp - 2}]; *)
x = 19388420541502052415023181862400644320856109242210129473969036670837927812712001294065340569317190971065623612833483348719063750922105644763470293383821549304218611533725984128410555135219843594743215431487532854201236942049431739859009029326135083197131841082305004187097365656209313098103984195857360903280355355938347392323702480639874859558402546622078649931740261959589337964262667462249598219992434862210211171730631533553036584463806696658286451939122375557452173116235901442885834169915787028835377421260900694790845850502170584720281865492989445776085999235578419298030394496891936630893462137903772254444412;
y = PowerMod[g, x, pp]
(* k = RandomInteger[{2, pp - 2}] with GCD[k, pp - 1] == 1 *)
k = 25840038656076583570845709196640226988912088787532103399945055631403245569738048837986638939500296917593367872237145622677545014859011619221461510035608028048558194690093360004063713511940437627395402477739530128849560481837443896393177594106921769411086123932633441204619335410811083070347525728337924732830093547935401570716970156447174068157206401755188936649990231791657160247521411061685063240544396301028848288290588923048510584380206337932696066091256195588915594103131857456465633835146330456067678938196350538664047540942320249779060306271521898656602556324381114743849175086661523154384961025289646756760781;
GCD[k, pp - 1]
r = PowerMod[g, k, pp]
kInv = PowerMod[k, -1, pp - 1]
s2 = Mod[(h4 - x*r)*kInv, pp - 1]
(* verification *)
PowerMod[g, h4, pp]
Mod[PowerMod[y, r, pp]*PowerMod[r, s2, pp], pp]
PowerMod[g, h4, pp] == Mod[PowerMod[y, r, pp]*PowerMod[r, s2, pp], pp]
