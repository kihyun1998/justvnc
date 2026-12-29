//! MS-Logon II, III and IV (security types 113, 118 and 119), UltraVNC's logins with a Windows
//! account, in the client role.

mod common;

use common::{VERSION_3_8, config, drain_transmit, receive, requiring_encryption};
use justvnc_client::{ClientConfig, ClientSession, HandshakeError};

const USERNAME: &str = "EXAMPLE\\jürgen";
const PASSWORD: &str = "justvnc-secret";

fn with_both() -> ClientConfig {
    config(Some(USERNAME), Some(PASSWORD))
}

fn allowing_ii(config: ClientConfig) -> ClientConfig {
    ClientConfig {
        allow_ms_logon_ii: true,
        ..config
    }
}

fn offering(security_types: &[u8]) -> Vec<u8> {
    let count = u8::try_from(security_types.len()).unwrap();
    [VERSION_3_8, &[count], security_types].concat()
}

/// What UltraVNC 1.8.3.2 and later, 1.8.2.6 to 1.8.3.1, and 1.6.1.0 offer, and then a list that holds
/// VNC authentication as well.
const LISTS: [&[u8]; 4] = [
    &[17, 117, 119, 118],
    &[17, 117, 118, 113],
    &[17, 117, 113],
    &[113, 2],
];

#[test]
fn refuses_every_one_of_them_where_encryption_is_required() {
    for offered in LISTS {
        for config in [with_both(), allowing_ii(with_both()), config(None, None)] {
            let mut session = ClientSession::new(requiring_encryption(config));

            let result = receive(&mut session, &offering(offered));

            assert_eq!(
                result,
                Err(HandshakeError::EncryptionUnavailable {
                    offered: offered.iter().map(|&t| u32::from(t)).collect()
                })
            );
            assert_eq!(drain_transmit(&mut session), VERSION_3_8);
        }
    }
}

#[cfg(not(feature = "ms-logon"))]
#[test]
fn does_not_know_them_without_the_feature() {
    for config in [with_both(), allowing_ii(with_both()), config(None, None)] {
        for offered in &LISTS[..3] {
            let mut session = ClientSession::new(config.clone());

            let result = receive(&mut session, &offering(offered));

            assert_eq!(
                result,
                Err(HandshakeError::NoSupportedSecurityType {
                    offered: offered.to_vec()
                })
            );
            assert_eq!(drain_transmit(&mut session), VERSION_3_8);
        }
    }
    let mut session = ClientSession::new(allowing_ii(with_both()));
    receive(&mut session, &offering(LISTS[3])).unwrap();
    assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x02");
}

#[cfg(feature = "ms-logon")]
mod with_the_feature {
    use justvnc_client::{Encoding, Event, Host};

    use super::*;
    use crate::common::{drain_events, server_init, without_set_encodings};

    /// One login of [`USERNAME`] with [`PASSWORD`]: what the server sends once its type is chosen, and
    /// the client's answer, computed by pycryptodome, cryptography and hashlib
    /// (`interop/ms_logon_answers.py`).
    #[derive(Debug)]
    struct Exchange {
        security_type: u8,
        server: &'static str,
        client: &'static str,
    }

    /// Numbers below 2^31, as UltraVNC makes them.
    const II: Exchange = Exchange {
        security_type: 113,
        server: "0000000041c64e6d000000007fffffff00000000667e42d8",
        client: concat!(
            "00000000558631d075b83a6fa27c5f3f620321175e2eb8630f136d3b085da28946e563c6808f",
            "a7b5dcea2ad3430551d07517227d63dbebca88cc189c80c3f75796b3b3a79491e9dce181d371",
            "60acc3813b726f67da876f46a83e37904d02a991775c171dec307e0788e43b27dbb597e86c7d",
            "e085aa2e34a552ad75cdb51e982a533bc403144ad1c046fbbbea614ba3ee972c6521fe1bdcb2",
            "19eef6c50fd819d324d2c1268f1b67aeaed93349f64de06f76a23bf67f62e760df6409233136",
            "a71f446b884a86658ed07455addad2850798320a6260fb95cd6f1b360f68fafbf6a9cf61b633",
            "09fc3749b370bcf6ebea16a3f435fbd3700e18a0c1e4363ecda3de36b2a73de15eb03eb79b38",
            "71fa941ea4db3e4ce55a7f64aa09ef629e3f25048b571096590822f408762a6fc08085138f8f",
            "a9925d18adc64d62c004465d476163d1abcfa8c777a4ff52"
        ),
    };

    /// Numbers that need all 64 bits.
    const II_OF_64_BITS: Exchange = Exchange {
        security_type: 113,
        server: "fedcba9876543210ffffffffffffffc552ffa44c8d74e93e",
        client: concat!(
            "97231521caa9446b326f9a2be7ebfad452172bcb3f76a6458f1b41476f2f72b344305b9d128f",
            "245c2dfa99e6718f8f10f997e2212b05cc712108a4d4ac23b3a56211f4e247b56c88502b0ec3",
            "8a599866052966a15b2530f4f9be91608e63b2c03606ec5d4765173fa6f89fa6695d23418594",
            "b605d65d84570f704a5fa83aec54acab916c11602f838018ef0ec148e40aebd59ebd14cd0652",
            "3c968216b35200085f6cf7f3108acf3977a9414944922d9bb44d3cbbd807abceb1e456e0cd28",
            "1247271a670b4a0c087c77162a75107402cc9ba29ba5cd98bae8505a58ae5e4ace1e567ebdf8",
            "7204f0d0229ef875c00f37377c6cae74973bcf1b8582afdb2e84552891a1d3981f186684c1ea",
            "b887649fb257129b85603e3a22c1bb122d0132fd17478e8071432436060af5e3a5123fea0ff3",
            "55c74c2ac257365c151a00e1d2ecc930664acbf1a956b7b6"
        ),
    };

    /// X25519, and then DES as in II.
    const III: Exchange = Exchange {
        security_type: 118,
        server: "605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c",
        client: concat!(
            "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c2a1fa601852b",
            "c22c0a71df8dbfc64f1815d2e94c725fb85adecd32ebd32f27b4336ae0c7fef90b479a41ad5a",
            "92cbac1ecd9cfcd10a44830e84643f2eb97fcab6e15dfe529cc599d0b77c844941f651a073f1",
            "5615a492d6cea56015a05aeb2efd14cc9797c93d2b2bcc075d61027aa004a100ec609d16b67e",
            "dd1dee4b14c915a49679994262d09a149bc321d0ee643bc2d409508a1115727bb21b8a597547",
            "d471ebd3407b1068d07c50ec10b10921162dde00ac86e3d1c731e3e21b83723a6073cbeaf7d5",
            "36b1eb2d68dcbd7be665ec6beb267a8aff632e32905294603c82023fc0f380af17b044ab896e",
            "ad863bc97bee92535c2c176ccc70edbb7bf19c1ba1813f2ccf8b76d98be8a011d7c15ff15de3",
            "bc04f9ae883b4ec532909258b88a6bd8855958d5dfc4e40195402132c91a5a4dd39bcf4648e5",
            "8a0e5edece0a94d54d6a"
        ),
    };

    /// X25519, and then XChaCha20-Poly1305.
    const IV: Exchange = Exchange {
        security_type: 119,
        server: "605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c",
        client: concat!(
            "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7cabe9f07f7540",
            "3c6ce2a9646cfc01fc79cb14f2eb3eaa7af5391ee212af00c660ed83072be478cf1e5e1e2acc",
            "9239f5b2dde98261dffcd441c4855fc26ca98a7f1bda85c0294f01586da5b5a6b72a9669e04a",
            "1dd399a6273e298949a01452a2ad984f85dc26e74b2008e25da4cf476cf60e98d147acac0830",
            "89c8850b26dad7117d4df36f94af3e721f0b6b06dde95614f09ef2111d29402b7e14e1b83914",
            "f5e8283cc10dfb4853df38df2cf14c7c21d3c8e0d18198471553a20637a4b37faa132f342867",
            "63b18605b9d92c7258cd13ff7fb4be0ff813bbb69d09d9c35817a3f247c30b16ed8350af2661",
            "51f56ba57abd7eb514d9e4dfe277db5a574dcbd99a1e504739f381f89662158a1951653eb33a",
            "c986f1faff344c488d5d5c4ffac2f5dd0613b20edb24a52017e9cdba29ac23f39726c62f2b61",
            "69ea1614200a9694371570dc7344a0a8864874431b4d6bcfdc3a7cf581ed88d886adcc10f92a",
            "8eeba3f3"
        ),
    };

    const EXCHANGES: [Exchange; 4] = [II, II_OF_64_BITS, III, IV];

    fn bytes(hex: &str) -> Vec<u8> {
        let (digits, _) = hex.as_bytes().as_chunks::<2>();
        digits
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn counting(bytes: &mut [u8]) {
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i + 1) as u8;
        }
    }

    fn session(config: ClientConfig) -> ClientSession {
        ClientSession::with_host_and_random(config, Host::default(), counting)
    }

    /// Everything the server sends in the login `exchange`, up to the end of ServerInit.
    fn whole_login(exchange: &Exchange) -> Vec<u8> {
        [
            &offering(&[exchange.security_type])[..],
            &bytes(exchange.server),
            &[0; 4],
            server_init(),
        ]
        .concat()
    }

    /// Everything the client sends for [`whole_login`]: ClientInit last.
    fn answers(exchange: &Exchange) -> Vec<u8> {
        [
            VERSION_3_8,
            &[exchange.security_type],
            &bytes(exchange.client),
            &[1],
        ]
        .concat()
    }

    #[test]
    fn logs_in_with_each_type_as_other_implementations_encrypt_it() {
        for exchange in EXCHANGES {
            let mut session = session(allowing_ii(with_both()));

            receive(&mut session, &whole_login(&exchange)).unwrap();

            let sent = drain_transmit(&mut session);
            let expected = answers(&exchange);
            assert_eq!(without_set_encodings(&sent, expected.len()), expected);
            let events = drain_events(&mut session);
            let [Event::Connected(desktop)] = &events[..] else {
                panic!("expected only Connected, got {events:?}");
            };
            assert_eq!((desktop.width, desktop.height), (48, 24));
            assert!(!session.is_encrypted());
        }
    }

    #[test]
    fn gives_the_same_result_wherever_the_servers_bytes_are_split() {
        for exchange in EXCHANGES {
            let server = whole_login(&exchange);
            let expected = answers(&exchange);
            for at in 0..=server.len() {
                let mut session = session(allowing_ii(with_both()));
                let (first, rest) = server.split_at(at);

                receive(&mut session, first).unwrap();
                let mut sent = drain_transmit(&mut session);
                receive(&mut session, rest).unwrap();
                sent.extend(drain_transmit(&mut session));

                assert_eq!(
                    without_set_encodings(&sent, expected.len()),
                    expected,
                    "{at}"
                );
                let events = drain_events(&mut session);
                assert!(matches!(events[..], [Event::Connected(_)]), "{events:?}");
            }
        }
    }

    #[test]
    fn takes_the_strongest_login_whatever_the_servers_order() {
        // The server's list, and what is chosen with II off and on.
        let cases: [(&[u8], u8, u8); 10] = [
            (LISTS[0], 119, 119),
            (LISTS[1], 118, 118),
            (LISTS[3], 2, 2),
            (&[2, 1, 113, 118, 119], 119, 119),
            (&[2, 1, 113, 118], 118, 118),
            (&[1, 113, 2], 1, 1),
            (&[118, 119], 119, 119),
            (&[113, 118], 118, 118),
            (&[2, 113], 2, 2),
            (&[113, 1], 1, 1),
        ];
        for (offered, ii_off, ii_on) in cases {
            for (config, chosen) in [(with_both(), ii_off), (allowing_ii(with_both()), ii_on)] {
                let mut session = session(config);

                receive(&mut session, &offering(offered)).unwrap();

                assert_eq!(
                    drain_transmit(&mut session),
                    [VERSION_3_8, &[chosen]].concat(),
                    "{offered:?}"
                );
            }
        }
        let mut session = session(allowing_ii(with_both()));
        receive(&mut session, &offering(LISTS[2])).unwrap();
        assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x71");
    }

    #[test]
    fn takes_an_encrypted_session_before_them() {
        let tls = Host {
            tls: true,
            ..Host::default()
        };
        let mut session = ClientSession::with_host(with_both(), tls);

        receive(&mut session, &offering(&[119, 118, 19])).unwrap();

        assert_eq!(drain_transmit(&mut session), b"RFB 003.008\n\x13");
    }

    #[cfg(feature = "rsa-aes")]
    #[test]
    fn takes_every_rsa_aes_login_before_them() {
        let server_keys = Host {
            server_keys: true,
            ..Host::default()
        };
        for security_type in [129, 5, 130, 6] {
            let mut session = ClientSession::with_host(with_both(), server_keys);

            receive(&mut session, &offering(&[119, 118, security_type])).unwrap();

            assert_eq!(
                drain_transmit(&mut session),
                [VERSION_3_8, &[security_type]].concat()
            );
        }
    }

    #[test]
    fn asks_for_the_credentials_that_are_missing() {
        for (username, password) in [(None, None), (Some(USERNAME), None), (None, Some(PASSWORD))] {
            let config = config(username, password);
            for (offered, config) in [
                (LISTS[0], config.clone()),
                (LISTS[1], config.clone()),
                (&[118][..], config.clone()),
                (LISTS[1], allowing_ii(config.clone())),
                (LISTS[2], allowing_ii(config)),
            ] {
                let mut session = session(config);

                let result = receive(&mut session, &offering(offered));

                assert_eq!(
                    result,
                    Err(HandshakeError::CredentialsRequired {
                        username: username.is_none(),
                        password: password.is_none(),
                    }),
                    "{offered:?}"
                );
                assert_eq!(drain_transmit(&mut session), VERSION_3_8);
            }
        }
    }

    #[test]
    fn passes_them_over_without_both_credentials_where_another_login_can_be_used() {
        for (config, offered, chosen) in [
            (config(None, None), &[119, 118, 113, 1][..], 1),
            (config(Some(USERNAME), None), &[119, 2, 1], 1),
            (config(None, Some(PASSWORD)), &[119, 118, 113, 2], 2),
        ] {
            let mut session = session(allowing_ii(config));

            receive(&mut session, &offering(offered)).unwrap();

            assert_eq!(
                drain_transmit(&mut session),
                [VERSION_3_8, &[chosen]].concat()
            );
        }
    }

    #[test]
    fn says_that_only_ii_is_left_where_it_is_not_allowed() {
        for config in [
            with_both(),
            config(None, None),
            config(Some(USERNAME), None),
            config(None, Some(PASSWORD)),
            config(Some(&"x".repeat(256)), Some(PASSWORD)),
        ] {
            for offered in [LISTS[2], &[113]] {
                let mut session = session(config.clone());

                let result = receive(&mut session, &offering(offered));

                assert_eq!(result, Err(HandshakeError::MsLogonIINotAllowed));
                assert_eq!(drain_transmit(&mut session), VERSION_3_8);
            }
        }
    }

    #[test]
    fn refuses_credentials_longer_than_their_fields() {
        for (username, password) in [(256, 63), (255, 64), (256, 64)] {
            let config = config(Some(&"u".repeat(username)), Some(&"p".repeat(password)));
            for offered in [&[119][..], &[118], &[113], &[119, 2]] {
                let mut session = session(allowing_ii(config.clone()));

                let result = receive(&mut session, &offering(offered));

                assert_eq!(
                    result,
                    Err(HandshakeError::CredentialsTooLong {
                        username: username > 255,
                        password: password > 63,
                    })
                );
                assert_eq!(drain_transmit(&mut session), VERSION_3_8);
            }
        }
        for exchange in EXCHANGES {
            let config = config(Some(&"u".repeat(255)), Some(&"p".repeat(63)));
            let mut session = session(allowing_ii(config));

            receive(&mut session, &whole_login(&exchange)).unwrap();

            let sent = drain_transmit(&mut session);
            let login = answers(&exchange).len();
            assert_eq!(sent[login - 1..][..2], [1, 2], "ClientInit, SetEncodings");
            let events = drain_events(&mut session);
            assert!(matches!(events[..], [Event::Connected(_)]), "{events:?}");
        }
    }

    #[test]
    fn reports_the_servers_reason_when_the_login_fails() {
        for exchange in EXCHANGES {
            let mut session = session(allowing_ii(with_both()));
            let login = [
                &offering(&[exchange.security_type])[..],
                &bytes(exchange.server),
            ]
            .concat();
            receive(&mut session, &login).unwrap();

            // The text UltraVNC sends where it has none of its own.
            let refused = [&[0, 0, 0, 1, 0, 0, 0, 23][..], b"authentication rejected"].concat();
            let result = receive(&mut session, &refused);

            assert_eq!(
                result,
                Err(HandshakeError::SecurityFailed {
                    reason: Some("authentication rejected".into())
                })
            );
            let sent = drain_transmit(&mut session);
            let answered = answers(&exchange);
            assert_eq!(sent, answered[..answered.len() - 1], "no ClientInit");
        }
    }

    #[test]
    fn refuses_server_values_that_give_no_key() {
        // A public key whose shared secret is all zeros whatever the client's: 0, 1 and p, the prime
        // 2^255 - 19, little-endian.
        let mut one = [0; 32];
        one[0] = 1;
        let mut prime = [0xff; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        let of_ii = [&7u64.to_be_bytes()[..], &[0; 8], &5u64.to_be_bytes()].concat();
        for (security_type, server) in [
            (119, &[0; 32][..]),
            (119, &one),
            (119, &prime),
            (118, &[0; 32]),
            (118, &one),
            (118, &prime),
            (113, &of_ii),
        ] {
            let mut session = session(allowing_ii(with_both()));
            receive(&mut session, &offering(&[security_type])).unwrap();
            drain_transmit(&mut session);

            let result = receive(&mut session, server);

            assert_eq!(result, Err(HandshakeError::InvalidMsLogonKey));
            assert_eq!(drain_transmit(&mut session), []);
        }
    }

    #[test]
    fn takes_any_other_numbers_from_the_server_without_a_panic() {
        let numbers = [0, 1, 2, u64::MAX - 1, u64::MAX];
        for generator in numbers {
            for modulus in &numbers[1..] {
                for public in numbers {
                    let mut session = session(allowing_ii(with_both()));
                    receive(&mut session, &offering(&[113])).unwrap();
                    drain_transmit(&mut session);

                    let values = [generator, *modulus, public].map(u64::to_be_bytes);
                    receive(&mut session, values.as_flattened()).unwrap();

                    assert_eq!(drain_transmit(&mut session).len(), 8 + 256 + 64);
                }
            }
        }
    }

    #[test]
    fn knows_them_only_as_security_types_a_server_lists() {
        // A 3.3 server chooses the type itself, and VeNCrypt has a list of its own.
        let mut session = session(allowing_ii(with_both()));
        let result = receive(&mut session, b"RFB 003.003\n\0\0\0\x77");
        assert_eq!(
            result,
            Err(HandshakeError::UnexpectedSecurityType { value: 119 })
        );

        let tls = Host {
            tls: true,
            ..Host::default()
        };
        let mut session = ClientSession::with_host(allowing_ii(with_both()), tls);
        let subtypes = b"\0\x02\0\x02\0\0\0\x77\0\0\0\x71";
        let result = receive(&mut session, &[&offering(&[19])[..], subtypes].concat());
        assert_eq!(
            result,
            Err(HandshakeError::NoSupportedVeNCryptSubtype {
                offered: vec![119, 113]
            })
        );
    }

    #[test]
    fn makes_new_random_numbers_for_each_login() {
        for exchange in EXCHANGES {
            let [first, second] = [(), ()].map(|()| {
                let config = ClientConfig {
                    encodings: vec![Encoding::Raw],
                    ..allowing_ii(with_both())
                };
                let mut session = ClientSession::new(config);
                receive(&mut session, &whole_login(&exchange)).unwrap();
                drain_transmit(&mut session)
            });

            assert_eq!(first.len(), second.len());
            // The client's public value, after the version and the security type.
            assert_ne!(first[13..21], second[13..21]);
        }
    }

    #[test]
    fn keeps_secrets_out_of_debug_output() {
        for exchange in EXCHANGES {
            let mut session = session(allowing_ii(with_both()));
            receive(&mut session, &offering(&[exchange.security_type])).unwrap();
            let before = format!("{session:?}");
            receive(&mut session, &bytes(exchange.server)).unwrap();

            let debug = format!("{before}{session:?}");

            assert!(debug.contains("MsLogon"), "{debug}");
            for secret in [PASSWORD, "jürgen", "106, 117, 115, 116", "1, 2, 3, 4"] {
                assert!(!debug.contains(secret), "{debug}");
            }
        }
    }
}
