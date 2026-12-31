//! The administration of a network, and what an applicant and a network that is off may not do.

use super::*;
use crate::protocol::chat::tests::{events, text};
use crate::protocol::chat::{ChatCommand, ReportReason};
use crate::protocol::control::{
    raw_find, raw_records, TAG_NETWORK_DISPLAY_NAME, TAG_NETWORK_UPSERT,
};

const APPLICANT: u64 = 3_700_081;
const VIP_APPLICANT: [u8; 4] = [26, 37, 0, 81];
const SETTINGS: u32 = 0x1329;
const ENABLED: u32 = 0x0B00_0316;

fn member(tag: TlvTag, nid: [u8; 16], rid: u64, role: u32, flags: u32) -> Vec<u8> {
    encoded(ServerOp::NetworksChanges, |enc| {
        enc.open(TAG_CHANGES).unwrap();
        enc.open(tag).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.int64(TAG_RID, rid).unwrap();
        enc.int32(TAG_ROLE, role).unwrap();
        // The official server leaves the field out when no flag is set.
        if flags != 0 {
            enc.int32(TlvTag(0x0100_03A4), flags).unwrap();
        }
        if tag == TAG_NETWORK_UPSERT {
            enc.text(TAG_NETWORK_DISPLAY_NAME, NETWORK_A).unwrap();
        }
        if tag == TAG_MEMBER_UPSERT {
            enc.int32(TAG_VIP, u32::from_be_bytes(VIP_APPLICANT))
                .unwrap();
            enc.text(TAG_NODE_NAME, "applicant").unwrap();
            enc.int32(TAG_PRESENCE, 1).unwrap();
        }
        enc.close().unwrap();
        enc.close().unwrap();
    })
}

/// Like the official server: some answers hold the network and the member in a record.
pub(in super::super) fn manage(
    s: &mut SecureSession<TcpStream, TcpStream>,
    msg: &[u8],
    state: &RaceState,
) -> anyhow::Result<()> {
    let request = raw_records(msg)?;
    let fields = raw_records(raw_find(&request, TAG_MANAGE_CONTAINER.0).unwrap())?;
    let action = management_action(msg).unwrap();
    let field = |tag: TlvTag| raw_find(&fields, tag.0);
    let settings = raw_find(&fields, SETTINGS)
        .map(raw_records)
        .transpose()?
        .unwrap_or_default();
    let nid: [u8; 16] = field(TAG_NID)
        .or(raw_find(&settings, TAG_NID.0))
        .unwrap()
        .try_into()?;
    let rid = field(TAG_RID).map(|rid| u64::from_be_bytes(rid.try_into().unwrap()));
    let refused = {
        let mut e = state.lock().unwrap();
        e.managed.push(fields.clone());
        e.refuse_management
    };
    let mut answer = TlvEncoder::new();
    answer.message(SERVER_DIRECTION, 37)?;
    answer.open(TAG_NETWORK_RESPONSE_CONTAINER)?;
    answer.int32(TAG_NETWORK_ACTION, action)?;
    for tag in [TAG_REQUEST_ID, TAG_CONTEXT] {
        answer.record(tag, field(tag).unwrap())?;
    }
    if let Some(code) = refused {
        answer.int32(TAG_ERROR_CODE, code)?;
    } else {
        let nested = match action {
            5 => Some(TAG_MEMBERSHIP),
            6 => Some(TlvTag(SETTINGS)),
            _ => None,
        };
        if let Some(tag) = nested {
            answer.open(tag)?;
        }
        answer.guid(TAG_NID, &nid)?;
        if let Some(rid) = rid {
            answer.int64(TAG_RID, rid)?;
        }
        if nested.is_some() {
            answer.close()?;
        }
    }
    answer.close()?;
    s.send(&answer.into_inner())?;
    if refused.is_none() {
        match (action, rid) {
            // The administrator gets no address again.
            (5, Some(rid)) => s.send(&member(TAG_MEMBERSHIP, nid, rid, 1, 0))?,
            (11, _) => {
                let off = raw_find(&fields, ENABLED) == Some(&[0; 4]);
                let flags = if off { 2 } else { 0 };
                s.send(&member(TAG_MEMBERSHIP, nid, OWN_RID, 1, flags))?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub(in super::super) fn search(
    s: &mut SecureSession<TcpStream, TcpStream>,
    msg: &[u8],
) -> anyhow::Result<()> {
    let request = raw_records(msg)?;
    let fields = raw_records(raw_find(&request, 0x1332).unwrap())?;
    let query = TlvMessage::parse(raw_find(&request, 0x1332).unwrap())?;
    let query = text_of(&query, TAG_NETWORK_NAME).unwrap();
    s.send(&msg_member_removed(NID_B, RID_PB))?;
    Ok(s.send(&encoded(ServerOp::PublicNetworks, |enc| {
        enc.open(TlvTag(0x1334)).unwrap();
        enc.record(TAG_REQUEST_ID, raw_find(&fields, TAG_REQUEST_ID.0).unwrap())
            .unwrap();
        enc.int64(TlvTag(0x0200_030F), 0).unwrap();
        enc.open(TlvTag(0x1333)).unwrap();
        enc.int32(TlvTag(0x0100_0341), 42).unwrap();
        enc.text(TAG_NETWORK_NAME, &format!("found for {query}"))
            .unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
    }))?)
}

/// A join without a password. Only the network C takes requests.
pub(in super::super) fn ask(
    s: &mut SecureSession<TcpStream, TcpStream>,
    request: &TlvMessage,
    name: &str,
) -> anyhow::Result<()> {
    let id = request.get_u64(TAG_REQUEST_ID).unwrap();
    if name != NETWORK_C {
        let sequence = request.get_u32(TAG_SEQUENCE).unwrap();
        return Ok(s.send(&msg_join_step(id, sequence, 0x6_0000_0007, &[]))?);
    }
    // Late answers to an earlier request, which this device gave up.
    s.send(&msg_join_step(id + 1, 1, 0x6_0000_0007, &[]))?;
    s.send(&msg_join_response_without_snapshot(
        id + 1,
        NETWORK_B,
        NID_B,
    ))?;
    Ok(s.send(&encoded(ServerOp::NetworkResponse, |enc| {
        enc.open(TAG_NETWORK_RESPONSE_CONTAINER).unwrap();
        enc.int32(TAG_NETWORK_ACTION, 2).unwrap();
        enc.int64(TAG_REQUEST_ID, id & 0xFFFF_FFFF).unwrap();
        enc.open(TAG_SNAPSHOT_CONTAINER).unwrap();
        enc.open(TAG_NETWORK_CONTAINER).unwrap();
        enc.guid(TAG_NID, &NID_C).unwrap();
        enc.int32(TAG_ROLE, 0).unwrap();
        enc.int32(TlvTag(0x0100_03A3), 1).unwrap();
        enc.text(TAG_NETWORK_NAME, name).unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
    }))?)
}

async fn membership(ctx: &DaemonContext, name: &str) -> Option<ipc::Membership> {
    let IpcResponse::PresenceSnapshot { memberships, .. } = ctx.presence_snapshot().await else {
        panic!("snapshot expected");
    };
    memberships.into_iter().find(|network| network.name == name)
}

async fn role_of(ctx: &DaemonContext, name: &str, rid: u64) -> Option<ipc::MemberRole> {
    let network = membership(ctx, name).await?;
    let member = network.members.iter().find(|m| m.rid == rid)?;
    Some(member.role)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applicant_is_not_authorized_before_the_approval() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    b.push_message(member(TAG_MEMBER_UPSERT, NID_A, APPLICANT, 0, 0));
    wait_until("the applicant", Duration::from_secs(4), async || {
        role_of(&ctx, NETWORK_A, APPLICANT).await == Some(ipc::MemberRole::Pending)
    })
    .await;
    assert!(plane.admission_revision(APPLICANT).is_err());
    assert!(!ctx.roster.lock().await.contains_key(&APPLICANT));
    assert!(member_networks(&ctx, APPLICANT).await.is_none());
    assert!(!is_success(
        &ctx.handle(IpcCommand::ConnectPeerViaBroker { rid: APPLICANT })
            .await
    ));

    let nid = u128::from_le_bytes(NID_A);
    let approve = IpcCommand::ManageNetworkApprove {
        nid,
        target_rid: APPLICANT,
    };
    b.with_state(|e| e.refuse_management = Some(20));
    let IpcResponse::NetworkActionResult {
        success: false,
        message,
        ..
    } = ctx.handle(approve.clone()).await
    else {
        panic!("the refusal was not told");
    };
    assert!(message.contains("only an administrator"), "{message}");
    assert!(plane.admission_revision(APPLICANT).is_err());

    b.with_state(|e| e.refuse_management = None);
    assert!(matches!(
        ctx.handle(approve).await,
        IpcResponse::NetworkActionResult { success: true, .. }
    ));
    wait_member(&ctx, APPLICANT, &[NID_A]).await;
    assert!(plane.admission_revision(APPLICANT).is_ok());
    let vip = ctx.roster.lock().await[&APPLICANT].vip;
    assert_eq!(
        vip.map(std::net::Ipv4Addr::from),
        Some(VIP_APPLICANT.into())
    );

    // Whoever loses the role loses the authorization too.
    b.push_message(member(TAG_MEMBERSHIP, NID_A, APPLICANT, 0, 0));
    wait_until("the loss", Duration::from_secs(4), async || {
        plane.admission_revision(APPLICANT).is_err()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn this_device_waits_for_the_approval_of_an_administrator() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let ask = async |name: &str| {
        ctx.handle(IpcCommand::JoinWithoutPassword {
            network_name: name.to_string(),
            public: false,
        })
        .await
    };
    let IpcResponse::Error { message, .. } = ask(NETWORK_B).await else {
        panic!("the refusal was not told");
    };
    assert!(message.contains("does not exist"), "{message}");
    let IpcResponse::Success { message } = ask(NETWORK_C).await else {
        panic!("not asked");
    };
    assert!(message.contains("must approve"), "{message}");
    let network = membership(&ctx, NETWORK_C).await.unwrap();
    assert_eq!(network.role, ipc::MemberRole::Pending);
    assert!(network.ask_to_join);
    assert_eq!(ipc_active_network(&ctx).await.as_deref(), Some(NETWORK_A));

    // The members come before the new role of this device.
    let plane = plane_of(&ctx).await;
    b.push_message(member(TAG_MEMBER_UPSERT, NID_C, APPLICANT, 2, 0));
    wait_until("the member", Duration::from_secs(4), async || {
        role_of(&ctx, NETWORK_C, APPLICANT).await == Some(ipc::MemberRole::Admin)
    })
    .await;
    assert!(plane.admission_revision(APPLICANT).is_err());
    b.push_message(member(TAG_MEMBERSHIP, NID_C, OWN_RID, 1, 0));
    wait_member(&ctx, APPLICANT, &[NID_C]).await;
    assert!(plane.admission_revision(APPLICANT).is_ok());
    let network = membership(&ctx, NETWORK_C).await.unwrap();
    assert_eq!(network.role, ipc::MemberRole::Member);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_password_ends_the_wait_for_an_administrator() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    let ask = IpcCommand::JoinWithoutPassword {
        network_name: NETWORK_C.to_string(),
        public: false,
    };
    assert!(is_success(&ctx.handle(ask).await));
    b.push_message(member(TAG_MEMBER_UPSERT, NID_C, APPLICANT, 1, 0));
    wait_until("the member", Duration::from_secs(4), async || {
        let evidence = ctx.presence.lock().await;
        evidence.records.contains_key(&(NID_C, APPLICANT))
    })
    .await;
    let plane = plane_of(&ctx).await;
    assert!(plane.admission_revision(APPLICANT).is_err());
    assert!(is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    wait_member(&ctx, APPLICANT, &[NID_C]).await;
    assert!(plane.admission_revision(APPLICANT).is_ok());
    let network = membership(&ctx, NETWORK_C).await.unwrap();
    assert_eq!(network.role, ipc::MemberRole::Member);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_members_are_authorized_only_while_this_device_is_one() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let allowed = |rid| plane.admission_revision(rid).is_ok();
    // An unknown role, and each kind of record that can bring the role of an applicant.
    for (record, role) in [
        (TAG_MEMBERSHIP, 7),
        (TAG_MEMBERSHIP, 0),
        (TAG_MEMBER_UPSERT, 0),
        (TAG_NETWORK_UPSERT, 0),
    ] {
        b.push_message(member(record, NID_A, OWN_RID, role, 0));
        wait_until("the loss", Duration::from_secs(4), async || {
            !allowed(RID_PA)
        })
        .await;
        assert!(allowed(RID_PS), "shared through B");
        let approval = match record {
            TAG_NETWORK_UPSERT => TAG_NETWORK_UPSERT,
            _ => TAG_MEMBERSHIP,
        };
        b.push_message(member(approval, NID_A, OWN_RID, 1, 0));
        wait_member(&ctx, RID_PA, &[NID_A]).await;
        assert!(allowed(RID_PA));
    }

    // The role changed while there was no connection to the server.
    b.with_state(|e| e.applicant_in.insert(NID_A));
    reconnect(&ctx, &b).await;
    wait_until(
        "the end after the login",
        Duration::from_secs(4),
        async || !allowed(RID_PA),
    )
    .await;
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    assert!(allowed(RID_PS) && allowed(RID_PB));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_that_is_off_authorizes_nobody() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    let _shared = open_channel(&plane, RID_PS, VIP_PS).await.unwrap();
    let nid = u128::from_le_bytes(NID_A);
    let switch = async |enable| ctx.handle(IpcCommand::SwitchNetwork { nid, enable }).await;
    assert!(matches!(
        switch(false).await,
        IpcResponse::NetworkActionResult { success: true, .. }
    ));
    // At once, without the message that follows the confirmation.
    assert!(plane.view(RID_PA).is_none() && plane.admission_revision(RID_PA).is_err());
    assert!(plane.admission_revision(RID_PS).is_ok(), "shared through B");
    assert!(plane.view(RID_PS).is_some_and(|link| !link.dead));
    assert!(membership(&ctx, NETWORK_A).await.unwrap().off);
    // A list of the members does not turn it on.
    b.push_message(msg_member_upsert(NID_A, RID_PA, VIP_PA));
    b.push_message(msg_member_upsert(NID_B, APPLICANT, VIP_APPLICANT));
    wait_member(&ctx, APPLICANT, &[NID_B]).await;
    assert!(plane.admission_revision(RID_PA).is_err());

    switch(true).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    assert!(plane.admission_revision(RID_PA).is_ok());
    assert!(!membership(&ctx, NETWORK_A).await.unwrap().off);

    // The same when the other device turns it off, and on again.
    b.push_message(member(TAG_MEMBERSHIP, NID_A, RID_PA, 1, 2));
    wait_until("the other device", Duration::from_secs(4), async || {
        plane.admission_revision(RID_PA).is_err()
    })
    .await;
    b.push_message(member(TAG_MEMBERSHIP, NID_A, RID_PA, 1, 0));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    assert!(plane.admission_revision(RID_PA).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_settings_of_a_network_reach_the_server() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let update = async |nid: [u8; 16], password: Option<&str>| {
        ctx.handle(IpcCommand::UpdateNetwork {
            nid: u128::from_le_bytes(nid),
            ask_to_join: true,
            closed: false,
            password: password.map(str::to_string),
        })
        .await
    };
    assert!(matches!(
        update(NID_A, Some("short")).await,
        IpcResponse::Error { code: 400, .. }
    ));
    assert!(matches!(
        update(NID_B, None).await,
        IpcResponse::Error { code: 404, .. }
    ));
    assert!(b.with_state(|e| e.managed.is_empty()));
    for password in [None, Some("another password")] {
        assert!(matches!(
            update(NID_A, password).await,
            IpcResponse::NetworkActionResult { success: true, .. }
        ));
        let sent = b.with_state(|e| e.managed.pop().unwrap());
        let settings = raw_records(raw_find(&sent, SETTINGS).unwrap()).unwrap();
        assert_eq!(raw_find(&settings, 0x0B00_0308), Some(&[0, 0, 0, 1][..]));
        assert_eq!(raw_find(&settings, 0x0B00_0323), Some(&[0; 4][..]));
        let verifier = raw_find(&settings, 0x0A00_0307);
        assert_eq!(verifier.is_some(), password.is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_member_is_silent_but_stays_connected() {
    const CHAT_A: u64 = 0xA7;
    let b = default_broker();
    b.with_state(|e| {
        e.chat
            .messages
            .insert(CHAT_A, vec![text(CHAT_A, 1 << 22, RID_PA, "one")])
    });
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    let own = IpcCommand::BlockUser {
        rid: OWN_RID,
        block: true,
    };
    assert!(!is_success(&ctx.handle(own).await));
    let block = IpcCommand::BlockUser {
        rid: RID_PA,
        block: true,
    };
    assert!(is_success(&ctx.handle(block).await));
    assert!(
        b.with_state(|e| e.chat.commands.contains(&ChatCommand::Block {
            rid: RID_PA,
            block: true,
        }))
    );
    b.push_message(encoded(ServerOp::NetworksChanges, |enc| {
        enc.open(TAG_CHANGES).unwrap();
        enc.open(TlvTag(0x1355)).unwrap();
        enc.int64(TAG_RID, RID_PA).unwrap();
        enc.int32(TAG_PRESENCE, 2).unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
    }));
    b.push_message(events(&[text(CHAT_A, 2 << 22, RID_PA, "two")]));
    b.push_message(events(&[text(CHAT_A, 3 << 22, RID_PS, "three")]));
    let messages = async || {
        let read = IpcCommand::ReadChat {
            chat: CHAT_A,
            older: false,
        };
        match ctx.handle(read).await {
            IpcResponse::ChatMessages { messages, .. } => messages,
            other => panic!("{other:?}"),
        }
    };
    wait_until("the messages", Duration::from_secs(4), async || {
        messages().await.len() == 3
    })
    .await;
    for message in messages().await {
        assert_eq!(message.blocked, message.author == RID_PA);
        assert_eq!(message.text.is_empty(), message.blocked);
    }
    let plane = plane_of(&ctx).await;
    assert!(plane.admission_revision(RID_PA).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_own_message_is_changed_and_only_one_of_others_is_reported() {
    const CHAT_A: u64 = 0xA7;
    let b = default_broker();
    b.with_state(|e| {
        e.chat
            .messages
            .insert(CHAT_A, vec![text(CHAT_A, 1 << 22, RID_PA, "one")])
    });
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let send = IpcCommand::SendChatMessage {
        chat: CHAT_A,
        text: "mine".into(),
        reply_to: Some(1 << 22),
    };
    assert!(is_success(&ctx.handle(send).await));
    let read = async || {
        let read = IpcCommand::ReadChat {
            chat: CHAT_A,
            older: false,
        };
        match ctx.handle(read).await {
            IpcResponse::ChatMessages { messages, .. } => messages,
            other => panic!("{other:?}"),
        }
    };
    let mine = read().await.last().unwrap().clone();
    let edit = async |message, text: &str| {
        ctx.handle(IpcCommand::EditChatMessage {
            chat: CHAT_A,
            message,
            text: text.into(),
        })
        .await
    };
    assert!(matches!(
        edit(1 << 22, "not mine").await,
        IpcResponse::Error { code: 403, .. }
    ));
    assert!(is_success(&edit(mine.id, "changed").await));
    let changed = read().await.last().unwrap().clone();
    assert_eq!((&*changed.text, changed.edited), ("changed", true));
    let report = async |message| {
        ctx.handle(IpcCommand::ReportChatMessage {
            chat: CHAT_A,
            message,
            reason: ReportReason::Spam,
            text: " again and again ".into(),
        })
        .await
    };
    assert!(!is_success(&report(mine.id).await), "an own message");
    assert!(!is_success(&report(77).await), "an unknown message");
    assert!(is_success(&report(1 << 22).await));
    assert!(b.with_state(|e| e.chat.commands.last()
        == Some(&ChatCommand::Report {
            message: 1 << 22,
            reason: ReportReason::Spam,
            text: "again and again".into(),
        })));
    let delete = |message| IpcCommand::DeleteChatMessage {
        chat: CHAT_A,
        message,
    };
    assert!(matches!(
        ctx.handle(delete(1 << 22)).await,
        IpcResponse::Error { code: 403, .. }
    ));
    let role = async |role| {
        let mut evidence = ctx.presence.lock().await;
        evidence.details.entry(NID_A).or_default().role = Some(role);
    };
    role(NetworkRole::Admin).await;
    assert!(matches!(
        edit(1 << 22, "not mine").await,
        IpcResponse::Error { code: 403, .. }
    ));
    assert!(is_success(&ctx.handle(delete(1 << 22)).await));
    role(NetworkRole::Member).await;
    let delete = delete(mine.id);
    assert!(is_success(&ctx.handle(delete.clone()).await));
    assert!(read().await.last().unwrap().deleted);
    assert!(!is_success(&ctx.handle(delete).await));
}
