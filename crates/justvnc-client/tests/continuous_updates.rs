mod common;

use common::{connected, drain_events, drain_transmit};
use justvnc_client::{ClientConfig, ClientSession, ContinuousUpdatesError, Event, Rect};

/// EndOfContinuousUpdates (rfbproto) is its message type alone.
const END_OF_CONTINUOUS_UPDATES: [u8; 1] = [150];

const AREA: Rect = Rect {
    x: 1,
    y: 2,
    width: 300,
    height: 400,
};
/// EnableContinuousUpdates as rfbproto lays it out: type 150, the flag, and `AREA`.
const ENABLE: [u8; 10] = [150, 1, 0, 1, 0, 2, 0x01, 0x2c, 0x01, 0x90];

fn told_that_the_server_has_them() -> ClientSession {
    let mut session = connected(ClientConfig::default());
    session.receive(&END_OF_CONTINUOUS_UPDATES).unwrap();
    assert_eq!(
        drain_events(&mut session),
        [Event::ServerHasContinuousUpdates]
    );
    session
}

#[test]
fn reports_once_that_the_server_has_them_and_every_later_end() {
    let mut session = told_that_the_server_has_them();
    assert_eq!(drain_transmit(&mut session), [], "turned on unasked");

    for _ in 0..2 {
        session.receive(&END_OF_CONTINUOUS_UPDATES).unwrap();
        assert_eq!(drain_events(&mut session), [Event::ContinuousUpdatesEnded]);
    }
}

#[test]
fn sends_nothing_before_the_server_has_said_that_it_has_them() {
    let mut session = connected(ClientConfig::default());

    let enabled = session.enable_continuous_updates(AREA);
    let disabled = session.disable_continuous_updates();

    assert_eq!(enabled, Err(ContinuousUpdatesError::Unsupported));
    assert_eq!(disabled, Err(ContinuousUpdatesError::Unsupported));
    assert_eq!(drain_transmit(&mut session), []);
}

#[test]
fn reports_the_end_that_answers_a_turning_off_after_turning_them_on_again() {
    let mut session = told_that_the_server_has_them();
    session.enable_continuous_updates(AREA).unwrap();
    session.disable_continuous_updates().unwrap();
    session.enable_continuous_updates(AREA).unwrap();

    session.receive(&END_OF_CONTINUOUS_UPDATES).unwrap();

    assert_eq!(drain_events(&mut session), [Event::ContinuousUpdatesEnded]);
}

#[test]
fn turns_them_on_for_an_area_again_for_another_and_off() {
    let mut session = told_that_the_server_has_them();

    session.enable_continuous_updates(AREA).unwrap();
    assert_eq!(drain_transmit(&mut session), ENABLE);

    session
        .enable_continuous_updates(Rect { x: 5, ..AREA })
        .unwrap();
    assert_eq!(drain_transmit(&mut session)[..4], [150, 1, 0, 5]);

    session.disable_continuous_updates().unwrap();
    assert_eq!(
        drain_transmit(&mut session),
        [150, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    session.receive(&END_OF_CONTINUOUS_UPDATES).unwrap();
    assert_eq!(drain_events(&mut session), [Event::ContinuousUpdatesEnded]);
    session.enable_continuous_updates(AREA).unwrap();
    assert_eq!(drain_transmit(&mut session), ENABLE);
}
