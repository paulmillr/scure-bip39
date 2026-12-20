import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import {
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  mnemonicToSeed,
  mnemonicToSeedSync,
  mnemonicToSeedWebcrypto,
  validateMnemonic,
} from '../src/index.ts';
import { wordlist as czechWordlist } from '../src/wordlists/czech.ts';
import { wordlist as englishWordlist } from '../src/wordlists/english.ts';
import { wordlist as frenchWordlist } from '../src/wordlists/french.ts';
import { wordlist as italianWordlist } from '../src/wordlists/italian.ts';
import { wordlist as japaneseWordlist } from '../src/wordlists/japanese.ts';
import { wordlist as koreanWordlist } from '../src/wordlists/korean.ts';
import { wordlist as portugueseWordlist } from '../src/wordlists/portuguese.ts';
import { wordlist as simplifiedChineseWordlist } from '../src/wordlists/simplified-chinese.ts';
import { wordlist as spanishWordlist } from '../src/wordlists/spanish.ts';
import { wordlist as traditionalChineseWordlist } from '../src/wordlists/traditional-chinese.ts';
import { deepStrictEqual, throws } from './assert.ts';
// Non-canonical wordlist from bitcoinjs/bip39: proves the coder makes no assumptions
// (alphabetical order, ASCII, prefix uniqueness) that only canonical lists satisfy.
import customWordlist from './custom-wordlist.json' with { type: 'json' };

export function equalsBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

describe('BIP39', () => {
  describe('canonical wordlists', () => {
    const entropy = '00000000000000000000000000000000';
    const vectors: Array<[string, string[], string, string]> = [
      [
        'Czech',
        czechWordlist,
        '7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc',
        'abdikace abdikace abdikace abdikace abdikace abdikace abdikace abdikace abdikace abdikace abdikace agrese',
      ],
      [
        'English',
        englishWordlist,
        '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda',
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
      ],
      [
        'French',
        frenchWordlist,
        'ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59',
        'abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abaisser abeille',
      ],
      [
        'Italian',
        italianWordlist,
        'd392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2',
        'abaco abaco abaco abaco abaco abaco abaco abaco abaco abaco abaco abete',
      ],
      [
        'Japanese',
        japaneseWordlist,
        '2eed0aef492291e061633d7ad8117f1a2b03eb80a29d0e4e3117ac2528d05ffd',
        'あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら',
      ],
      [
        'Korean',
        koreanWordlist,
        '9e95f86c167de88f450f0aaf89e87f6624a57f973c67b516e338e8e8b8897f60',
        '가격 가격 가격 가격 가격 가격 가격 가격 가격 가격 가격 가능',
      ],
      [
        'Portuguese',
        portugueseWordlist,
        '2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f',
        'abacate abacate abacate abacate abacate abacate abacate abacate abacate abacate abacate abater',
      ],
      [
        'Simplified Chinese',
        simplifiedChineseWordlist,
        '5c5942792bd8340cb8b27cd592f1015edf56a8c5b26276ee18a482428e7c5726',
        '的 的 的 的 的 的 的 的 的 的 的 在',
      ],
      [
        'Spanish',
        spanishWordlist,
        '46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b',
        'ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco ábaco abierto',
      ],
      [
        'Traditional Chinese',
        traditionalChineseWordlist,
        '417b26b3d8500a4ae3d59717d7011952db6fc2fb84b807f3f94ac734e89c1b5f',
        '的 的 的 的 的 的 的 的 的 的 的 在',
      ],
    ];

    for (const [language, wordlist, digest, mnemonic] of vectors) {
      it(`matches the fixed ${language} vector and full-list digest`, () => {
        deepStrictEqual(
          bytesToHex(sha256(utf8ToBytes(`${wordlist.join('\n')}\n`))),
          digest,
          'canonical wordlist SHA-256'
        );
        deepStrictEqual(entropyToMnemonic(hexToBytes(entropy), wordlist), mnemonic);
        deepStrictEqual(bytesToHex(mnemonicToEntropy(mnemonic, wordlist)), entropy);
      });
    }
  });

  describe('Mnemonic generation', () => {
    it('create a valid menomic', () => {
      const mnemonic = generateMnemonic(englishWordlist, 128);
      deepStrictEqual(validateMnemonic(mnemonic, englishWordlist), true);
    });
  });

  describe('Mnemonic validation', () => {
    it('accept valid menomics', () => {
      deepStrictEqual(
        validateMnemonic(
          'jump police vessel depth mutual idea cable soap trophy dust hold wink',
          englishWordlist
        ),
        true
      );

      deepStrictEqual(
        validateMnemonic(
          'koala óxido urbe crudo momia idioma boina rostro títere dilema himno víspera',
          spanishWordlist
        ),
        true
      );

      deepStrictEqual(
        validateMnemonic(
          'grunhido nevasca turbo coeso listagem galinha baronesa refugiar teclado cumprir fragata vinco',
          portugueseWordlist
        ),
        true
      );
    });

    it('reject invalid menomics', () => {
      deepStrictEqual(validateMnemonic('asd', englishWordlist), false);
      deepStrictEqual(
        validateMnemonic(generateMnemonic(englishWordlist, 128), spanishWordlist),
        false
      );
    });
  });

  describe('Entropy-mnemonic convertions', () => {
    describe('Should convert from mnemonic to entropy and back', () => {
      it('work with the English wodlist', () => {
        const mnemonic = generateMnemonic(englishWordlist, 128);
        const entropy = mnemonicToEntropy(mnemonic, englishWordlist);
        deepStrictEqual(entropyToMnemonic(entropy, englishWordlist), mnemonic);
      });

      it('work with the Spanish wodlist', () => {
        const mnemonic = generateMnemonic(spanishWordlist, 128);
        const entropy = mnemonicToEntropy(mnemonic, spanishWordlist);
        deepStrictEqual(entropyToMnemonic(entropy, spanishWordlist), mnemonic);
      });
    });
  });

  describe('Mnemonic to seed', () => {
    describe('Without passphrase', () => {
      const MENMONIC =
        'koala óxido urbe crudo momia idioma boina rostro títere dilema himno víspera';

      const SEED = hexToBytes(
        'e9dc495a155c2c5b577847874323853efc11e2379cc25fdcd26f3ad2ecca8b05d2a0e995fb6738dbcf65760e571863e0e8f518b5626b7865ac74f2ab814c050f'
      );

      describe('Sync', () => {
        it('recover the right seed', () => {
          const recoveredSeed = mnemonicToSeedSync(MENMONIC);
          deepStrictEqual(equalsBytes(SEED, recoveredSeed), true);
        });
      });

      describe('Async', () => {
        it('recover the right seed', async () => {
          const recoveredSeed = await mnemonicToSeed(MENMONIC);
          deepStrictEqual(equalsBytes(SEED, recoveredSeed), true);
          const recoveredSeedWeb = await mnemonicToSeedWebcrypto(MENMONIC);
          deepStrictEqual(equalsBytes(SEED, recoveredSeedWeb), true);
        });
      });
    });

    describe('With passphrase', () => {
      const MENMONIC =
        'koala óxido urbe crudo momia idioma boina rostro títere dilema himno víspera';

      const PASSPHRASE = 'passphrase';

      const SEED = hexToBytes(
        'c54939df37bf94ab65973c6c1b8e5eaf855dc4ab200698961c398685714c99f9d9e5c8518769619ba606bdaf5254d4ef34c0789089a2e4f21e357a1aae906f9d'
      );

      describe('Sync', () => {
        it('recover the right seed', () => {
          const recoveredSeed = mnemonicToSeedSync(MENMONIC, PASSPHRASE);
          deepStrictEqual(SEED, recoveredSeed);
        });
      });

      describe('Async', () => {
        it('recover the right seed', async () => {
          const recoveredSeed = await mnemonicToSeed(MENMONIC, PASSPHRASE);
          deepStrictEqual(SEED, recoveredSeed);
          const recoveredSeedWeb = await mnemonicToSeedWebcrypto(MENMONIC, PASSPHRASE);
          deepStrictEqual(equalsBytes(SEED, recoveredSeedWeb), true);
        });
      });
    });
  });
  // Based on https://github.com/bitcoinjs/bip39/blob/cfea218ee2e6c3157baabb1e2ec684d36cce89c5/test/index.js
  const VECTORS: Record<string, Array<[string, string, string]>> = {
    english: [
      [
        '00000000000000000000000000000000',
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
        'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
      ],
      [
        '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
        'legal winner thank year wave sausage worth useful legal winner thank yellow',
        '2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607',
      ],
      [
        '80808080808080808080808080808080',
        'letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
        'd71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8',
      ],
      [
        'ffffffffffffffffffffffffffffffff',
        'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong',
        'ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069',
      ],
      [
        '000000000000000000000000000000000000000000000000',
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent',
        '035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa',
      ],
      [
        '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
        'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will',
        'f2b94508732bcbacbcc020faefecfc89feafa6649a5491b8c952cede496c214a0c7b3c392d168748f2d4a612bada0753b52a1c7ac53c1e93abd5c6320b9e95dd',
      ],
      [
        '808080808080808080808080808080808080808080808080',
        'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always',
        '107d7c02a5aa6f38c58083ff74f04c607c2d2c0ecc55501dadd72d025b751bc27fe913ffb796f841c49b1d33b610cf0e91d3aa239027f5e99fe4ce9e5088cd65',
      ],
      [
        'ffffffffffffffffffffffffffffffffffffffffffffffff',
        'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when',
        '0cd6e5d827bb62eb8fc1e262254223817fd068a74b5b449cc2f667c3f1f985a76379b43348d952e2265b4cd129090758b3e3c2c49103b5051aac2eaeb890a528',
      ],
      [
        '0000000000000000000000000000000000000000000000000000000000000000',
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art',
        'bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8',
      ],
      [
        '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
        'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title',
        'bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87',
      ],
      [
        '8080808080808080808080808080808080808080808080808080808080808080',
        'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless',
        'c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f',
      ],
      [
        'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
        'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote',
        'dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad',
      ],
      [
        '77c2b00716cec7213839159e404db50d',
        'jelly better achieve collect unaware mountain thought cargo oxygen act hood bridge',
        'b5b6d0127db1a9d2226af0c3346031d77af31e918dba64287a1b44b8ebf63cdd52676f672a290aae502472cf2d602c051f3e6f18055e84e4c43897fc4e51a6ff',
      ],
      [
        'b63a9c59a6e641f288ebc103017f1da9f8290b3da6bdef7b',
        'renew stay biology evidence goat welcome casual join adapt armor shuffle fault little machine walk stumble urge swap',
        '9248d83e06f4cd98debf5b6f010542760df925ce46cf38a1bdb4e4de7d21f5c39366941c69e1bdbf2966e0f6e6dbece898a0e2f0a4c2b3e640953dfe8b7bbdc5',
      ],
      [
        '3e141609b97933b66a060dcddc71fad1d91677db872031e85f4c015c5e7e8982',
        'dignity pass list indicate nasty swamp pool script soccer toe leaf photo multiply desk host tomato cradle drill spread actor shine dismiss champion exotic',
        'ff7f3184df8696d8bef94b6c03114dbee0ef89ff938712301d27ed8336ca89ef9635da20af07d4175f2bf5f3de130f39c9d9e8dd0472489c19b1a020a940da67',
      ],
      [
        '0460ef47585604c5660618db2e6a7e7f',
        'afford alter spike radar gate glance object seek swamp infant panel yellow',
        '65f93a9f36b6c85cbe634ffc1f99f2b82cbb10b31edc7f087b4f6cb9e976e9faf76ff41f8f27c99afdf38f7a303ba1136ee48a4c1e7fcd3dba7aa876113a36e4',
      ],
      [
        '72f60ebac5dd8add8d2a25a797102c3ce21bc029c200076f',
        'indicate race push merry suffer human cruise dwarf pole review arch keep canvas theme poem divorce alter left',
        '3bbf9daa0dfad8229786ace5ddb4e00fa98a044ae4c4975ffd5e094dba9e0bb289349dbe2091761f30f382d4e35c4a670ee8ab50758d2c55881be69e327117ba',
      ],
      [
        '2c85efc7f24ee4573d2b81a6ec66cee209b2dcbd09d8eddc51e0215b0b68e416',
        'clutch control vehicle tonight unusual clog visa ice plunge glimpse recipe series open hour vintage deposit universe tip job dress radar refuse motion taste',
        'fe908f96f46668b2d5b37d82f558c77ed0d69dd0e7e043a5b0511c48c2f1064694a956f86360c93dd04052a8899497ce9e985ebe0c8c52b955e6ae86d4ff4449',
      ],
      [
        'eaebabb2383351fd31d703840b32e9e2',
        'turtle front uncle idea crush write shrug there lottery flower risk shell',
        'bdfb76a0759f301b0b899a1e3985227e53b3f51e67e3f2a65363caedf3e32fde42a66c404f18d7b05818c95ef3ca1e5146646856c461c073169467511680876c',
      ],
      [
        '7ac45cfe7722ee6c7ba84fbc2d5bd61b45cb2fe5eb65aa78',
        'kiss carry display unusual confirm curtain upgrade antique rotate hello void custom frequent obey nut hole price segment',
        'ed56ff6c833c07982eb7119a8f48fd363c4a9b1601cd2de736b01045c5eb8ab4f57b079403485d1c4924f0790dc10a971763337cb9f9c62226f64fff26397c79',
      ],
      [
        '4fa1a8bc3e6d80ee1316050e862c1812031493212b7ec3f3bb1b08f168cabeef',
        'exile ask congress lamp submit jacket era scheme attend cousin alcohol catch course end lucky hurt sentence oven short ball bird grab wing top',
        '095ee6f817b4c2cb30a5a797360a81a40ab0f9a4e25ecd672a3f58a0b5ba0687c096a6b14d2c0deb3bdefce4f61d01ae07417d502429352e27695163f7447a8c',
      ],
      [
        '18ab19a9f54a9274f03e5209a2ac8a91',
        'board flee heavy tunnel powder denial science ski answer betray cargo cat',
        '6eff1bb21562918509c73cb990260db07c0ce34ff0e3cc4a8cb3276129fbcb300bddfe005831350efd633909f476c45c88253276d9fd0df6ef48609e8bb7dca8',
      ],
      [
        '18a2e1d81b8ecfb2a333adcb0c17a5b9eb76cc5d05db91a4',
        'board blade invite damage undo sun mimic interest slam gaze truly inherit resist great inject rocket museum chief',
        'f84521c777a13b61564234bf8f8b62b3afce27fc4062b51bb5e62bdfecb23864ee6ecf07c1d5a97c0834307c5c852d8ceb88e7c97923c0a3b496bedd4e5f88a9',
      ],
      [
        '15da872c95a13dd738fbf50e427583ad61f18fd99f628c417a61cf8343c90419',
        'beyond stage sleep clip because twist token leaf atom beauty genius food business side grid unable middle armed observe pair crouch tonight away coconut',
        'b15509eaa2d09d3efd3e006ef42151b30367dc6e3aa5e44caba3fe4d3e352e65101fbdb86a96776b91946ff06f8eac594dc6ee1d3e82a42dfe1b40fef6bcc3fd',
      ],
    ],
    japanese: [
      [
        '00000000000000000000000000000000',
        'あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら',
        'a262d6fb6122ecf45be09c50492b31f92e9beb7d9a845987a02cefda57a15f9c467a17872029a9e92299b5cbdf306e3a0ee620245cbd508959b6cb7ca637bd55',
      ],
      [
        '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
        'そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　やちん　そつう　れきだい　ほんやく　わかめ',
        'aee025cbe6ca256862f889e48110a6a382365142f7d16f2b9545285b3af64e542143a577e9c144e101a6bdca18f8d97ec3366ebf5b088b1c1af9bc31346e60d9',
      ],
      [
        '80808080808080808080808080808080',
        'そとづら　あまど　おおう　あこがれる　いくぶん　けいけん　あたえる　いよく　そとづら　あまど　おおう　あかちゃん',
        'e51736736ebdf77eda23fa17e31475fa1d9509c78f1deb6b4aacfbd760a7e2ad769c714352c95143b5c1241985bcb407df36d64e75dd5a2b78ca5d2ba82a3544',
      ],
      [
        'ffffffffffffffffffffffffffffffff',
        'われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　ろんぶん',
        '4cd2ef49b479af5e1efbbd1e0bdc117f6a29b1010211df4f78e2ed40082865793e57949236c43b9fe591ec70e5bb4298b8b71dc4b267bb96ed4ed282c8f7761c',
      ],
      [
        '000000000000000000000000000000000000000000000000',
        'あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あらいぐま',
        'd99e8f1ce2d4288d30b9c815ae981edd923c01aa4ffdc5dee1ab5fe0d4a3e13966023324d119105aff266dac32e5cd11431eeca23bbd7202ff423f30d6776d69',
      ],
      [
        '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
        'そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　やちん　そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　やちん　そつう　れいぎ',
        'eaaf171efa5de4838c758a93d6c86d2677d4ccda4a064a7136344e975f91fe61340ec8a615464b461d67baaf12b62ab5e742f944c7bd4ab6c341fbafba435716',
      ],
      [
        '808080808080808080808080808080808080808080808080',
        'そとづら　あまど　おおう　あこがれる　いくぶん　けいけん　あたえる　いよく　そとづら　あまど　おおう　あこがれる　いくぶん　けいけん　あたえる　いよく　そとづら　いきなり',
        'aec0f8d3167a10683374c222e6e632f2940c0826587ea0a73ac5d0493b6a632590179a6538287641a9fc9df8e6f24e01bf1be548e1f74fd7407ccd72ecebe425',
      ],
      [
        'ffffffffffffffffffffffffffffffffffffffffffffffff',
        'われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　りんご',
        'f0f738128a65b8d1854d68de50ed97ac1831fc3a978c569e415bbcb431a6a671d4377e3b56abd518daa861676c4da75a19ccb41e00c37d086941e471a4374b95',
      ],
      [
        '0000000000000000000000000000000000000000000000000000000000000000',
        'あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　いってい',
        '23f500eec4a563bf90cfda87b3e590b211b959985c555d17e88f46f7183590cd5793458b094a4dccc8f05807ec7bd2d19ce269e20568936a751f6f1ec7c14ddd',
      ],
      [
        '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
        'そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　やちん　そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　やちん　そつう　れきだい　ほんやく　わかす　りくつ　ばいか　ろせん　まんきつ',
        'cd354a40aa2e241e8f306b3b752781b70dfd1c69190e510bc1297a9c5738e833bcdc179e81707d57263fb7564466f73d30bf979725ff783fb3eb4baa86560b05',
      ],
      [
        '8080808080808080808080808080808080808080808080808080808080808080',
        'そとづら　あまど　おおう　あこがれる　いくぶん　けいけん　あたえる　いよく　そとづら　あまど　おおう　あこがれる　いくぶん　けいけん　あたえる　いよく　そとづら　あまど　おおう　あこがれる　いくぶん　けいけん　あたえる　うめる',
        '6b7cd1b2cdfeeef8615077cadd6a0625f417f287652991c80206dbd82db17bf317d5c50a80bd9edd836b39daa1b6973359944c46d3fcc0129198dc7dc5cd0e68',
      ],
      [
        'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
        'われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　われる　らいう',
        'a44ba7054ac2f9226929d56505a51e13acdaa8a9097923ca07ea465c4c7e294c038f3f4e7e4b373726ba0057191aced6e48ac8d183f3a11569c426f0de414623',
      ],
      [
        '77c2b00716cec7213839159e404db50d',
        'せまい　うちがわ　あずき　かろう　めずらしい　だんち　ますく　おさめる　ていぼう　あたる　すあな　えしゃく',
        '344cef9efc37d0cb36d89def03d09144dd51167923487eec42c487f7428908546fa31a3c26b7391a2b3afe7db81b9f8c5007336b58e269ea0bd10749a87e0193',
      ],
      [
        'b63a9c59a6e641f288ebc103017f1da9f8290b3da6bdef7b',
        'ぬすむ　ふっかつ　うどん　こうりつ　しつじ　りょうり　おたがい　せもたれ　あつめる　いちりゅう　はんしゃ　ごますり　そんけい　たいちょう　らしんばん　ぶんせき　やすみ　ほいく',
        'b14e7d35904cb8569af0d6a016cee7066335a21c1c67891b01b83033cadb3e8a034a726e3909139ecd8b2eb9e9b05245684558f329b38480e262c1d6bc20ecc4',
      ],
      [
        '3e141609b97933b66a060dcddc71fad1d91677db872031e85f4c015c5e7e8982',
        'くのう　てぬぐい　そんかい　すろっと　ちきゅう　ほあん　とさか　はくしゅ　ひびく　みえる　そざい　てんすう　たんぴん　くしょう　すいようび　みけん　きさらぎ　げざん　ふくざつ　あつかう　はやい　くろう　おやゆび　こすう',
        '32e78dce2aff5db25aa7a4a32b493b5d10b4089923f3320c8b287a77e512455443298351beb3f7eb2390c4662a2e566eec5217e1a37467af43b46668d515e41b',
      ],
      [
        '0460ef47585604c5660618db2e6a7e7f',
        'あみもの　いきおい　ふいうち　にげる　ざんしょ　じかん　ついか　はたん　ほあん　すんぽう　てちがい　わかめ',
        '0acf902cd391e30f3f5cb0605d72a4c849342f62bd6a360298c7013d714d7e58ddf9c7fdf141d0949f17a2c9c37ced1d8cb2edabab97c4199b142c829850154b',
      ],
      [
        '72f60ebac5dd8add8d2a25a797102c3ce21bc029c200076f',
        'すろっと　にくしみ　なやむ　たとえる　へいこう　すくう　きない　けってい　とくべつ　ねっしん　いたみ　せんせい　おくりがな　まかい　とくい　けあな　いきおい　そそぐ',
        '9869e220bec09b6f0c0011f46e1f9032b269f096344028f5006a6e69ea5b0b8afabbb6944a23e11ebd021f182dd056d96e4e3657df241ca40babda532d364f73',
      ],
      [
        '2c85efc7f24ee4573d2b81a6ec66cee209b2dcbd09d8eddc51e0215b0b68e416',
        'かほご　きうい　ゆたか　みすえる　もらう　がっこう　よそう　ずっと　ときどき　したうけ　にんか　はっこう　つみき　すうじつ　よけい　くげん　もくてき　まわり　せめる　げざい　にげる　にんたい　たんそく　ほそく',
        '713b7e70c9fbc18c831bfd1f03302422822c3727a93a5efb9659bec6ad8d6f2c1b5c8ed8b0b77775feaf606e9d1cc0a84ac416a85514ad59f5541ff5e0382481',
      ],
      [
        'eaebabb2383351fd31d703840b32e9e2',
        'めいえん　さのう　めだつ　すてる　きぬごし　ろんぱ　はんこ　まける　たいおう　さかいし　ねんいり　はぶらし',
        '06e1d5289a97bcc95cb4a6360719131a786aba057d8efd603a547bd254261c2a97fcd3e8a4e766d5416437e956b388336d36c7ad2dba4ee6796f0249b10ee961',
      ],
      [
        '7ac45cfe7722ee6c7ba84fbc2d5bd61b45cb2fe5eb65aa78',
        'せんぱい　おしえる　ぐんかん　もらう　きあい　きぼう　やおや　いせえび　のいず　じゅしん　よゆう　きみつ　さといも　ちんもく　ちわわ　しんせいじ　とめる　はちみつ',
        '1fef28785d08cbf41d7a20a3a6891043395779ed74503a5652760ee8c24dfe60972105ee71d5168071a35ab7b5bd2f8831f75488078a90f0926c8e9171b2bc4a',
      ],
      [
        '4fa1a8bc3e6d80ee1316050e862c1812031493212b7ec3f3bb1b08f168cabeef',
        'こころ　いどう　きあつ　そうがんきょう　へいあん　せつりつ　ごうせい　はいち　いびき　きこく　あんい　おちつく　きこえる　けんとう　たいこ　すすめる　はっけん　ていど　はんおん　いんさつ　うなぎ　しねま　れいぼう　みつかる',
        '43de99b502e152d4c198542624511db3007c8f8f126a30818e856b2d8a20400d29e7a7e3fdd21f909e23be5e3c8d9aee3a739b0b65041ff0b8637276703f65c2',
      ],
      [
        '18ab19a9f54a9274f03e5209a2ac8a91',
        'うりきれ　さいせい　じゆう　むろん　とどける　ぐうたら　はいれつ　ひけつ　いずれ　うちあわせ　おさめる　おたく',
        '3d711f075ee44d8b535bb4561ad76d7d5350ea0b1f5d2eac054e869ff7963cdce9581097a477d697a2a9433a0c6884bea10a2193647677977c9820dd0921cbde',
      ],
      [
        '18a2e1d81b8ecfb2a333adcb0c17a5b9eb76cc5d05db91a4',
        'うりきれ　うねる　せっさたくま　きもち　めんきょ　へいたく　たまご　ぜっく　びじゅつかん　さんそ　むせる　せいじ　ねくたい　しはらい　せおう　ねんど　たんまつ　がいけん',
        '753ec9e333e616e9471482b4b70a18d413241f1e335c65cd7996f32b66cf95546612c51dcf12ead6f805f9ee3d965846b894ae99b24204954be80810d292fcdd',
      ],
      [
        '15da872c95a13dd738fbf50e427583ad61f18fd99f628c417a61cf8343c90419',
        'うちゅう　ふそく　ひしょ　がちょう　うけもつ　めいそう　みかん　そざい　いばる　うけとる　さんま　さこつ　おうさま　ぱんつ　しひょう　めした　たはつ　いちぶ　つうじょう　てさぎょう　きつね　みすえる　いりぐち　かめれおん',
        '346b7321d8c04f6f37b49fdf062a2fddc8e1bf8f1d33171b65074531ec546d1d3469974beccb1a09263440fc92e1042580a557fdce314e27ee4eabb25fa5e5fe',
      ],
    ],
    custom: [
      [
        '00000000000000000000000000000000',
        'aband0n aband0n aband0n aband0n aband0n aband0n aband0n aband0n aband0n aband0n aband0n ab0ut',
        'a3f1b782bc3315cea2f93e8a6db3190a18b4870afe6fb40f6e3ac2fdc2216dfe33b7ef97e31845f710231d8a7a30a49fe82df5707f4a35917a92337a4da8184d',
      ],
      [
        '15da872c95a13dd738fbf50e427583ad61f18fd99f628c417a61cf8343c90419',
        'b3y0nd 5tag3 5l33p cl1p b3cau53 tw15t t0k3n l3af at0m b3auty g3n1u5 f00d bu51n355 51d3 gr1d unabl3 m1ddl3 arm3d 0b53rv3 pa1r cr0uch t0n1ght away c0c0nut',
        '2e9a0929ca67cd8c1a11cf71abee2c8b51c2555758f37a133ea9f491f55c352a4a831b2bf8dda61e9a4ed0ffeeae7324704f26d1304ab35ffebf8c997f73badd',
      ],
    ],
  };
  describe('BIP39-lib vectors', () => {
    function testVector(
      description: string,
      wordlist: string[],
      password: string,
      v: [string, string, string],
      i: number
    ) {
      const [entropy, mnemonic, seed] = v;
      it(`for ${description} (${i}), ${entropy}`, async () => {
        deepStrictEqual(
          bytesToHex(mnemonicToEntropy(mnemonic, wordlist)),
          entropy,
          'mnemonicToEntropy'
        );
        deepStrictEqual(
          bytesToHex(mnemonicToSeedSync(mnemonic, password)),
          seed,
          'mnemonicToSeedSync'
        );
        const res = await mnemonicToSeed(mnemonic, password);
        deepStrictEqual(bytesToHex(res), seed, 'mnemonicToSeed');
        const res2 = await mnemonicToSeedWebcrypto(mnemonic, password);
        deepStrictEqual(bytesToHex(res2), seed, 'mnemonicToSeedWeb');

        deepStrictEqual(
          entropyToMnemonic(hexToBytes(entropy), wordlist),
          mnemonic,
          'entropyToMnemonic'
        );
        deepStrictEqual(validateMnemonic(mnemonic, wordlist), true, 'validateMnemonic');
      });
    }
    for (let i = 0; i < VECTORS.english.length; i++) {
      testVector('English', englishWordlist, 'TREZOR', VECTORS.english[i], i);
    }
    for (let i = 0; i < VECTORS.japanese.length; i++) {
      testVector(
        'Japanese',
        japaneseWordlist,
        '㍍ガバヴァぱばぐゞちぢ十人十色',
        VECTORS.japanese[i],
        i
      );
    }
    it('Invalid entropy', () => {
      throws(() => entropyToMnemonic(Uint8Array.of(), englishWordlist));
      throws(() => entropyToMnemonic(new Uint8Array([0, 0, 0]), englishWordlist));
      throws(() => entropyToMnemonic(new Uint8Array(1028), englishWordlist));
    });
    for (let i = 0; i < VECTORS.custom.length; i++) {
      testVector('Custom wordlist', customWordlist, '', VECTORS.custom[i], i);
    }
    it('validator constructors', () => {
      const badWordlist = englishWordlist.slice() as unknown[];
      badWordlist[0] = 1;
      throws(() => entropyToMnemonic(Uint8Array.of(), englishWordlist), RangeError);
      throws(() => entropyToMnemonic(new Uint8Array(16), [] as any), TypeError);
      throws(() => entropyToMnemonic(new Uint8Array(16), badWordlist as any), TypeError);
      throws(() => generateMnemonic(englishWordlist, 129), RangeError);
      throws(() => generateMnemonic(englishWordlist, 288), RangeError);
    });
    it('rejects ill-formed Unicode wordlist entries', async () => {
      const malformedWordlist = englishWordlist.slice();
      // Keep the invalid entry outside this entropy's indexes to prove the complete list is checked.
      malformedWordlist[2047] = '\ud800';
      await throws(() => entropyToMnemonic(new Uint8Array(16), malformedWordlist));
    });
    it('UTF8 passwords', () => {
      for (const [_, mnemonic, seed] of VECTORS.japanese) {
        const password = '㍍ガバヴァぱばぐゞちぢ十人十色';
        const normalizedPassword = 'メートルガバヴァぱばぐゞちぢ十人十色';
        deepStrictEqual(
          bytesToHex(mnemonicToSeedSync(mnemonic, password)),
          seed,
          'mnemonicToSeedSync normalizes passwords'
        );
        deepStrictEqual(
          bytesToHex(mnemonicToSeedSync(mnemonic, normalizedPassword)),
          seed,
          'mnemonicToSeedSync leaves normalizes passwords as-is'
        );
      }
    });
    it('rejects ill-formed Unicode without replacing valid characters', async () => {
      const mnemonic =
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
      for (const invalid of ['\ud800', '\udfff']) {
        await throws(() => mnemonicToSeedSync(mnemonic, invalid));
        await throws(() => mnemonicToSeed(mnemonic, invalid));
        await throws(() => mnemonicToSeedWebcrypto(mnemonic, invalid));
      }

      const malformedMnemonic = mnemonic.replace('about', '\ud800');
      await throws(() => mnemonicToSeedSync(malformedMnemonic));
      await throws(() => mnemonicToSeed(malformedMnemonic));
      await throws(() => mnemonicToSeedWebcrypto(malformedMnemonic));

      // U+FFFD and a correctly paired supplementary character remain valid and consistent.
      for (const valid of ['\ufffd', '😀']) {
        const expected = mnemonicToSeedSync(mnemonic, valid);
        deepStrictEqual(await mnemonicToSeed(mnemonic, valid), expected);
        deepStrictEqual(await mnemonicToSeedWebcrypto(mnemonic, valid), expected);
      }
    });
    it('generateMnemonic can vary entropy length', () => {
      deepStrictEqual(
        generateMnemonic(englishWordlist, 160).split(' ').length,
        15,
        'can vary generated entropy bit length'
      );
    });
    it('validateMnemonic', () => {
      deepStrictEqual(
        validateMnemonic('sleep kitten', englishWordlist),
        false,
        'fails for a mnemonic that is too short'
      );
      deepStrictEqual(
        validateMnemonic('sleep kitten sleep kitten sleep kitten', englishWordlist),
        false,
        'fails for a mnemonic that is too short'
      );
      deepStrictEqual(
        validateMnemonic(
          'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about end grace oxygen maze bright face loan ticket trial leg cruel lizard bread worry reject journey perfect chef section caught neither install industry',
          englishWordlist
        ),
        false,
        'fails for a mnemonic that is too long'
      );
      deepStrictEqual(
        validateMnemonic(
          'turtle front uncle idea crush write shrug there lottery flower risky shell',
          englishWordlist
        ),
        false,
        'fails if mnemonic words are not in the word list'
      );
      deepStrictEqual(
        validateMnemonic(
          'sleep kitten sleep kitten sleep kitten sleep kitten sleep kitten sleep kitten',
          englishWordlist
        ),
        false,
        'fails for invalid checksum'
      );
    });
  });

  // Naive reference implementation, used as an oracle. Converts via binary strings,
  // sharing no logic with the bit packing in src/index.ts.
  describe('differential oracle', () => {
    function naiveEntropyToWords(entropy: Uint8Array, wordlist: string[]): string[] {
      const csBits = entropy.length / 4;
      let bits = '';
      for (const byte of entropy) bits += byte.toString(2).padStart(8, '0');
      bits += sha256(entropy)[0]!.toString(2).padStart(8, '0').slice(0, csBits);
      const words = [];
      for (let i = 0; i < bits.length; i += 11)
        words.push(wordlist[parseInt(bits.slice(i, i + 11), 2)]!);
      return words;
    }
    // Returns undefined for a bad word or checksum.
    function naiveWordsToEntropy(words: string[], wordlist: string[]): Uint8Array | undefined {
      let bits = '';
      for (const word of words) {
        const index = wordlist.indexOf(word);
        if (index === -1) return undefined;
        bits += index.toString(2).padStart(11, '0');
      }
      const csBits = bits.length / 33;
      const entropy = new Uint8Array((bits.length - csBits) / 8);
      for (let i = 0; i < entropy.length; i++)
        entropy[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
      const cs = sha256(entropy)[0]!.toString(2).padStart(8, '0').slice(0, csBits);
      return bits.endsWith(cs) ? entropy : undefined;
    }
    const wordlists: [string[], string][] = [
      [englishWordlist, ' '],
      [japaneseWordlist, '　'],
      [customWordlist, ' '],
    ];
    it('encode and round-trip like the naive implementation', () => {
      for (const [wordlist, sep] of wordlists) {
        for (const size of [16, 20, 24, 28, 32]) {
          const cases = [new Uint8Array(size), new Uint8Array(size).fill(0xff)];
          for (let i = 0; i < 100; i++) cases.push(randomBytes(size));
          for (const entropy of cases) {
            const mnemonic = entropyToMnemonic(entropy, wordlist);
            deepStrictEqual(mnemonic, naiveEntropyToWords(entropy, wordlist).join(sep));
            deepStrictEqual(equalsBytes(mnemonicToEntropy(mnemonic, wordlist), entropy), true);
          }
        }
      }
    });
    it('reject unknown words before checksum verification', () => {
      const words = entropyToMnemonic(new Uint8Array(16), englishWordlist).split(' ');
      words[5] = 'notaword';
      let err: unknown;
      try {
        mnemonicToEntropy(words.join(' '), englishWordlist);
      } catch (e) {
        err = e;
      }
      deepStrictEqual(err instanceof Error && err.message, 'Unknown word: notaword');
    });
    it('accept and reject mutated phrases like the naive implementation', () => {
      for (const [wordlist, sep] of wordlists) {
        for (const size of [16, 20, 24, 28, 32]) {
          for (let i = 0; i < 100; i++) {
            const words = entropyToMnemonic(randomBytes(size), wordlist).split(sep);
            // Swap one word for a random one; checksum now only matches by chance.
            const pos = Math.floor(Math.random() * words.length);
            words[pos] = wordlist[Math.floor(Math.random() * 2048)]!;
            const mutated = words.join(sep);
            const expected = naiveWordsToEntropy(words, wordlist);
            deepStrictEqual(validateMnemonic(mutated, wordlist), expected !== undefined);
            if (expected !== undefined)
              deepStrictEqual(equalsBytes(mnemonicToEntropy(mutated, wordlist), expected), true);
          }
        }
      }
    });
  });
});

it('generateMnemonic rejects strength below 128 bits before calling randomBytes', () => {
  for (const s of [-32, 0, 32, 64, 96]) {
    throws(() => generateMnemonic(english, s), /Invalid entropy/);
  }
});

it.runWhen(import.meta.url);
