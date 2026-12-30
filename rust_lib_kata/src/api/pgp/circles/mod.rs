use anyhow::anyhow;
use flutter_rust_bridge::frb;
use sequoia_cert_store::Store;
use sequoia_openpgp::Fingerprint;
#[cfg(feature = "flutter")]
use serde::ser::SerializeMap;

use crate::api::db::store::{CertDao, OnlyIdType};
use crate::api::pgp::cert::MaybeCert;
use crate::api::pgp::PgpServiceTrait;
use crate::api::{PgpApp, PgpAppTrait};
use crate::{
    api::{
        db::store::CircleWithMembers,
        pgp::{
            circles::{
                app::{AppMember, CircleApp, MaybeDeleted, MemberTag},
                circle::Circle,
            },
            UserHandle,
        },
        SqliteDb,
    },
    error::{AppResult, InternalErr},
};

#[cfg(feature = "flutter")]
use crate::frb_generated::{RustAutoOpaque, StreamSink};

#[cfg(not(feature = "flutter"))]
pub use crate::circles::CircleOr;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::{collections::BTreeMap, hash::Hash};

pub mod app;
pub mod circle;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[frb(opaque)]
pub struct CircleHandle {
    pub id: UserHandle,
    pub circle_type: CircleType,
}
// #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
// pub(crate) struct BinCircleHandle {
//     pub(crate) id: Vec<u8>,
//     pub(crate) circle_type: CircleType,
// }

// impl BinCircleHandle {
//     pub(crate) fn non_bin(&self) -> Result<CircleHandle> {
//         let res = CircleHandle {
//             id: match self.circle_type {
//                 CircleType::App => UserHandle::KeyHandle(
//                     KeyHandle::Fingerprint(Fingerprint::try_from(self.id.as_slice())?),
//                     None,
//                 )
//                 .name(),
//             },
//             circle_type: (),
//         };

//         Ok(res)
//     }
// }

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MaybeDeletedFull {
    Member(CircleOr),
    Deleted(CircleHandle),
}

impl MaybeDeletedFull {
    pub(crate) fn member_type(&self) -> String {
        match self {
            Self::Member(m) => match m {
                CircleOr::App(_) => "app".to_owned(),
                CircleOr::User(_) => "user".to_owned(),
                CircleOr::Circle(_) => "circle".to_owned(),
            },
            Self::Deleted(_) => "TODO DELETED".to_owned(),
        }
    }
    fn option(&self) -> Option<&'_ CircleOr> {
        match self {
            Self::Member(v) => Some(v),
            Self::Deleted(_) => None,
        }
    }

    pub(crate) fn into_option(self) -> Option<CircleOr> {
        match self {
            Self::Member(member) => Some(member),
            Self::Deleted(_) => None,
        }
    }

    fn thin(self) -> MaybeDeleted {
        match self {
            Self::Member(v) => MaybeDeleted::Member(v.handle()),
            Self::Deleted(v) => MaybeDeleted::Deleted(v),
        }
    }

    fn option_mut(&mut self) -> Option<&'_ mut CircleOr> {
        match self {
            Self::Member(v) => Some(v),
            Self::Deleted(_) => None,
        }
    }

    fn is_none(&self) -> bool {
        match self {
            Self::Deleted(_) => true,
            Self::Member(_) => false,
        }
    }
}

impl CircleHandle {
    pub(crate) fn get_bin(&self) -> AppResult<Vec<u8>> {
        let mut res = self.id.as_bytes().to_owned();

        res.push(self.circle_type.get_type_u8());

        Ok(res)
    }

    fn as_read<'a>(&'a self) -> impl std::io::Read + Send + Sync + 'a {
        self.id.as_bytes()
    }

    fn get_bytes(&self) -> AppResult<Vec<u8>> {
        match self.circle_type {
            CircleType::Circle => Ok(self.id.as_bytes().to_owned()),
            CircleType::App => Ok(self.id.as_bytes().to_owned()),
            CircleType::User => Ok(self.id.as_bytes().to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, PartialOrd, Eq, Ord)]
#[frb(non_opaque)]
enum CircleOrRef<'a> {
    Circle(&'a Circle),
    User(&'a UserHandle),
    App(&'a CircleApp),
}

#[cfg(feature = "flutter")]
#[derive(Debug, Clone)]
#[frb(non_opaque)]
pub enum CircleOr {
    Circle(RustAutoOpaque<Circle>),
    User(RustAutoOpaque<UserHandle>),
    App(RustAutoOpaque<CircleApp>),
}

#[cfg(feature = "flutter")]
impl Serialize for CircleOr {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::Error;
        match self {
            Self::Circle(s) => serializer.serialize_newtype_variant(
                "CircleOr",
                0,
                "Circle",
                &*s.try_read().map_err(|e| S::Error::custom(e))?,
            ),
            Self::User(u) => serializer.serialize_newtype_variant(
                "CircleOr",
                1,
                "User",
                &*u.try_read().map_err(|e| S::Error::custom(e))?,
            ),
            Self::App(a) => serializer.serialize_newtype_variant(
                "CircleOr",
                2,
                "App",
                &*a.try_read().map_err(|e| S::Error::custom(e))?,
            ),
        }
    }
}

impl PartialEq for CircleOr {
    fn eq(&self, other: &Self) -> bool {
        let me = match self {
            CircleOr::App(app) => CircleOrRef::App(&app.blocking_read()),
            CircleOr::User(user) => CircleOrRef::User(&user.blocking_read()),
            CircleOr::Circle(circle) => CircleOrRef::Circle(&circle.blocking_read()),
        };

        let alt = match other {
            CircleOr::App(app) => CircleOrRef::App(&app.blocking_read()),
            CircleOr::User(user) => CircleOrRef::User(&user.blocking_read()),
            CircleOr::Circle(circle) => CircleOrRef::Circle(&circle.blocking_read()),
        };

        alt.eq(&me)
    }
}

impl PartialOrd for CircleOr {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        let me = match self {
            CircleOr::App(app) => CircleOrRef::App(&app.blocking_read()),
            CircleOr::User(user) => CircleOrRef::User(&user.blocking_read()),
            CircleOr::Circle(circle) => CircleOrRef::Circle(&circle.blocking_read()),
        };

        let alt = match other {
            CircleOr::App(app) => CircleOrRef::App(&app.blocking_read()),
            CircleOr::User(user) => CircleOrRef::User(&user.blocking_read()),
            CircleOr::Circle(circle) => CircleOrRef::Circle(&circle.blocking_read()),
        };

        me.partial_cmp(&alt)
    }
}

impl Eq for CircleOr {}

impl Ord for CircleOr {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let me = match self {
            CircleOr::App(app) => CircleOrRef::App(&app.blocking_read()),
            CircleOr::User(user) => CircleOrRef::User(&user.blocking_read()),
            CircleOr::Circle(circle) => CircleOrRef::Circle(&circle.blocking_read()),
        };

        let alt = match other {
            CircleOr::App(app) => CircleOrRef::App(&app.blocking_read()),
            CircleOr::User(user) => CircleOrRef::User(&user.blocking_read()),
            CircleOr::Circle(circle) => CircleOrRef::Circle(&circle.blocking_read()),
        };
        me.cmp(&alt)
    }
}

impl CircleLike for CircleOr {
    #[frb(sync)]
    fn get_id(&self) -> Vec<u8> {
        match self {
            Self::App(a) => a.blocking_read().get_id(),
            Self::User(u) => u.blocking_read().get_id(),
            Self::Circle(c) => c.blocking_read().get_id(),
        }
    }
    #[frb(sync)]
    fn get_id_userhandle(&self) -> UserHandle {
        match self {
            Self::App(a) => a.blocking_read().get_id_userhandle(),
            Self::User(u) => u.blocking_read().get_id_userhandle(),
            Self::Circle(c) => c.blocking_read().get_id_userhandle(),
        }
    }
    #[frb(sync)]
    fn get_member(&self, id: &CircleHandle) -> anyhow::Result<Option<CircleEntry>> {
        match self {
            Self::App(a) => a.blocking_read().get_member(id),
            Self::User(u) => u.blocking_read().get_member(id),
            Self::Circle(c) => c.blocking_read().get_member(id),
        }
    }
    #[frb(sync)]
    fn get_type(&self) -> CircleType {
        match self {
            Self::App(a) => a.blocking_read().get_type(),
            Self::User(u) => u.blocking_read().get_type(),
            Self::Circle(c) => c.blocking_read().get_type(),
        }
    }

    fn insert(&self, db: &SqliteDb) -> anyhow::Result<()> {
        self.to_db(db)
    }

    #[cfg(feature = "flutter")]
    fn iter_members(&self, sink: StreamSink<CircleEntry>) {
        match self {
            Self::App(a) => a.blocking_read().iter_members(sink),
            Self::User(u) => u.blocking_read().iter_members(sink),
            Self::Circle(c) => c.blocking_read().iter_members(sink),
        }
    }

    fn verify(&self) -> anyhow::Result<bool> {
        match self {
            Self::App(a) => a.blocking_read().verify(),
            Self::User(u) => u.blocking_read().verify(),
            Self::Circle(c) => c.blocking_read().verify(),
        }
    }

    fn get_members(&self) -> Vec<CircleEntry> {
        match self {
            Self::App(a) => a.blocking_read().get_members(),
            Self::Circle(c) => c.blocking_read().get_members(),
            Self::User(u) => u.blocking_read().get_members(),
        }
    }

    fn validate(&self) -> anyhow::Result<bool> {
        match self {
            Self::App(a) => a.blocking_read().validate(),
            Self::Circle(c) => c.blocking_read().validate(),
            Self::User(u) => u.blocking_read().validate(),
        }
    }

    #[frb(sync)]
    fn handle(&self) -> CircleHandle {
        match self {
            Self::App(a) => a.blocking_read().handle(),
            Self::Circle(c) => c.blocking_read().handle(),
            Self::User(u) => u.blocking_read().handle(),
        }
    }

    #[frb(sync)]
    fn get_owner(&self) -> Option<UserHandle> {
        match self {
            Self::App(a) => a.blocking_read().get_owner(),
            Self::Circle(c) => c.blocking_read().get_owner(),
            Self::User(u) => u.blocking_read().get_owner(),
        }
    }

    #[frb(sync)]
    fn get_name(&self) -> String {
        match self {
            Self::App(a) => a.blocking_read().get_name(),
            Self::Circle(c) => c.blocking_read().get_name(),
            Self::User(u) => u.blocking_read().get_name(),
        }
    }
}

impl Hash for CircleOr {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.get_id());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TagOr {
    content: MaybeDeletedFull,
    tag: Option<MemberTag>,
}

pub type ParentCache<'a> = BTreeMap<(String, UserHandle), &'a CircleWithMembers>;

impl PgpApp {
    #[cfg(feature = "flutter")]
    pub(crate) fn maybe_cert_from_fingerprint(&self, v: &UserHandle) -> MaybeCert {
        self.get_stub_from_fingerprint(&v)
            .map(|v| MaybeCert::Full {
                cert: RustAutoOpaque::new(v),
            })
            .unwrap_or_else(|_| MaybeCert::Fingerprint {
                fpr: RustAutoOpaque::new(v.clone()),
            })
    }

    #[cfg(not(feature = "flutter"))]
    pub(crate) fn maybe_cert_from_fingerprint(&self, v: &UserHandle) -> MaybeCert {
        self.get_stub_from_fingerprint(&v)
            .map(|v| MaybeCert::Full { cert: v })
            .unwrap_or_else(|_| MaybeCert::Fingerprint { fpr: v.clone() })
    }

    pub fn fill_missing_cards(&self, parent: &CircleHandle) -> anyhow::Result<()> {
        let ids = self.get_db().get_missing_ids_for_parent(
            &parent.id.fingerprint(),
            parent.circle_type.get_type_str(),
        )?;

        log::error!("missing ids: {ids:?}");

        for OnlyIdType { node, node_type } in ids {
            let node_type = CircleType::from_str(&node_type)?;
            if let CircleType::User = node_type {
                let card = CircleOr::from_cert(UserHandle::from_raw_hex(&node)?);
                card.to_db(&self.get_db())?;
            }
        }
        Ok(())
    }

    pub fn fill_all_missing_cards(&self) -> anyhow::Result<()> {
        let ids = self.get_db().get_all_missing_ids()?;

        log::error!("missing ids: {ids:?}");

        for OnlyIdType { node, node_type } in ids {
            let node_type = CircleType::from_str(&node_type)?;
            if let CircleType::User = node_type {
                let card = CircleOr::from_cert(UserHandle::from_raw_hex(&node)?);
                card.to_db(&self.get_db())?;
            }
        }

        Ok(())
    }

    pub fn reindex(&self) -> anyhow::Result<()> {
        let ids = self.get_db().get_circles_missing_idx()?;

        for OnlyIdType { node, node_type } in ids {
            match CircleType::from_str(&node_type)? {
                CircleType::User => {
                    let handle = UserHandle::from_hex(&node)?;
                    log::error!("reindex cert: {handle:?}");
                    match self.get_key_from_fingerprint(&handle) {
                        Ok(cert) => {
                            let circle = CircleOr::from_user(cert.cert.fingerprint);
                            circle.to_db(&self.get_db())?;
                        }
                        Err(err) => log::error!("reindex failed {err}"),
                    }
                }
                CircleType::App => {
                    self.get_db().set_idx_app(&node, &node_type)?;
                }
                ty => {}
            }
        }
        Ok(())
    }

    pub fn get_circles_join_search(&self, query: &str) -> anyhow::Result<Vec<CircleWithMembers>> {
        let out = self.get_db().get_circles_join_search(query)?;

        Ok(out)
    }

    pub fn circles_from_db(
        &self,
        members: Vec<CircleWithMembers>,
        users: bool,
        parent: Option<CircleHandle>,
        all: bool,
    ) -> AppResult<Vec<CircleOr>> {
        let out = CircleOr::get_parent_cache(&members)?;
        let parent = match parent {
            Some(parent) => out
                .get(&(
                    parent.circle_type.get_type_str().to_owned(),
                    UserHandle::RawBytes(parent.get_bytes()?),
                ))
                .map(|v| {
                    let v = v.get_parent_tuple().unwrap();
                    log::debug!("get_parent_vec={out:?}");
                    v
                })
                .flatten(),
            None => None,
        };
        log::debug!("parent = {parent:?}");

        let res = self.get_children(&out, &members, parent, &None, all)?;

        let mut res = if users {
            res.into_iter()
                .map(|(_, v)| v)
                .flat_map(|v| v.content.into_option())
                .filter(|p| match p {
                    CircleOr::User(_) => false,
                    _ => true,
                })
                .chain(self.pgp.store.read().certs().map(|v| {
                    CircleOr::from_cert(UserHandle::from_fingerprint(
                        v.fingerprint(),
                        v.userids().map(|v| v.to_string()).next(),
                    ))
                }))
                .collect::<Vec<_>>()
        } else {
            res.into_iter()
                .map(|(_, v)| v)
                .flat_map(|v| v.content.into_option())
                .filter(|p| match p {
                    CircleOr::User(_) => false,
                    _ => true,
                })
                .collect::<Vec<_>>()
        };

        res.sort();

        // log::debug!("get! {res:#?}");
        Ok(res)
    }

    fn get_children(
        &self,
        members: &ParentCache,
        actual: &Vec<CircleWithMembers>,
        parent: Option<(String, UserHandle)>,
        start: &Option<CircleHandle>,
        all: bool,
    ) -> AppResult<BTreeMap<CircleHandle, TagOr>> {
        log::debug!("get_children cache={}", members.len());
        log::debug!("actual={actual:?}");
        let mut visited = BTreeSet::new();
        self.get_children_parent(members, actual, parent, start, all, &mut visited, false)
    }

    fn get_children_parent(
        &self,
        members: &ParentCache,
        actual: &Vec<CircleWithMembers>,
        parent: Option<(String, UserHandle)>,
        start: &Option<CircleHandle>,
        all: bool,
        visited: &mut BTreeSet<(String, UserHandle)>,
        mut die: bool,
    ) -> AppResult<BTreeMap<CircleHandle, TagOr>> {
        // log::error!("get_children_parent {parent:?}");

        let mut out = BTreeMap::new();

        if die {
            return Ok(out);
        }

        if let Some(ref parent) = parent {
            if parent.0 == "circle" || parent.0 == "app" {
                if !visited.insert(parent.clone()) {
                    log::error!("cycle detected {parent:?}, dying on next call");
                    die = true;
                }
            }
        }

        for item in actual {
            // log::error!("for item in actual {item:?}");
            let pv = item.get_parent_tuple()?;
            let n = item.get_id_tuple()?;
            // log::error!("get_parent_vec {}", pv.is_none());

            if pv != parent && !all {
                // log::debug!("skipping pv={pv:?} parent={parent:?}");
                continue;
            }

            log::debug!(
                "not skipping parent={parent:?} child={} type={}",
                UserHandle::RawBytes(item.get_id()?.to_owned()).fingerprint(),
                item.circle_type
            );

            let mut handle = item.get_id_userhandle()?;
            // log::error!("attempting get key");
            match self.get_key_from_fingerprint(&handle) {
                Ok(key) => match key.ids.first() {
                    Some(id) => handle.set_name(id.clone()),
                    None => (),
                },
                Err(err) => log::error!("failed to fetch key {err}"),
            }
            // log::error!("get key complete");
            // log::debug!("get_children_parent {item:?}");
            match item.circle_type.as_ref() {
                "user" => {
                    let handle = CircleOr::from_user(handle);
                    out.insert(
                        handle.handle(),
                        TagOr {
                            content: MaybeDeletedFull::Member(handle),
                            tag: item.get_tag()?,
                        },
                    );
                }
                "circle" => {
                    let mut circle =
                        Circle::new_mut(item.get_id()?, item.get_author()?, None, self.clone())?;

                    circle.inner.members = self
                        .get_children_parent(members, actual, Some(n), start, false, visited, die)?
                        .into_iter()
                        .flat_map(|(_, u)| u.content.into_option().map(|u| u.handle()))
                        .collect();

                    // circle.update_digest();
                    log::debug!(
                        "pushing circle id={} actual={} members={}",
                        UserHandle::RawBytes(circle.get_id().to_owned()).fingerprint(),
                        UserHandle::RawBytes(item.get_id()?.to_owned()).fingerprint(),
                        circle.get_members().len()
                    );

                    circle.validate()?;
                    let circle = CircleOr::from_circle(circle);

                    out.insert(
                        circle.handle(),
                        TagOr {
                            content: MaybeDeletedFull::Member(circle),
                            tag: item.get_tag()?,
                        },
                    );
                }
                "app" => {
                    let mut app = CircleApp::new_empty(
                        item.get_author()?,
                        item.sig.clone(),
                        item.name
                            .as_ref()
                            .ok_or(InternalErr::InvalidRow)?
                            .to_owned(),
                        self.clone(),
                    )?;

                    app.inner.children = self
                        .get_children_parent(members, actual, Some(n), start, false, visited, die)?
                        .into_iter()
                        .flat_map(|(v, u)| {
                            u.tag.map(|tag| {
                                (
                                    v,
                                    AppMember {
                                        member: u.content.thin(),
                                        tag,
                                    },
                                )
                            })
                        })
                        .collect();
                    app.validate()?;
                    let id = CircleHandle {
                        id: app.get_id_userhandle(),
                        circle_type: CircleType::App,
                    };
                    let app = if item.deleted.unwrap_or_default() {
                        log::debug!("app with members {:?}", app.inner.children);
                        MaybeDeletedFull::Deleted(item.handle()?)
                    } else {
                        MaybeDeletedFull::Member(CircleOr::from_app(app))
                    };

                    out.insert(
                        id,
                        TagOr {
                            content: app,
                            tag: item.get_tag()?,
                        },
                    );
                }
                _ => return Err(InternalErr::InvalidCircleType(item.circle_type.clone())),
            }
        }

        if let Some(ref parent) = parent {
            visited.remove(parent);
        }
        Ok(out)
    }
}

impl CircleOr {
    #[cfg(feature = "flutter")]
    pub(crate) fn empty() -> Self {
        Self::User(RustAutoOpaque::new(UserHandle::RawBytes(vec![])))
    }

    #[cfg(not(feature = "flutter"))]
    pub(crate) fn empty() -> Self {
        Self::from_user(UserHandle::RawBytes(vec![]))
    }

    #[cfg(feature = "flutter")]
    pub fn add(&self, circle: &CircleOr, tag: MemberTag, db: &PgpApp) -> anyhow::Result<()> {
        match self {
            CircleOr::Circle(c) => {
                let mut inner = c.blocking_write();
                inner.inner.members.insert(circle.handle());
                inner.update_digest()?;
                inner.to_db(&db.get_db())?;
            }
            CircleOr::App(a) => {
                let mut inner = a.blocking_write();

                match circle {
                    CircleOr::Circle(c) => inner.add_circle(&c.blocking_read(), tag)?,
                    CircleOr::App(a) => inner.add_app(&a.blocking_read(), tag)?,
                    CircleOr::User(u) => inner.add_user(&u.blocking_read(), tag)?,
                };
                inner.to_db(&db.get_db())?;
            }
            CircleOr::User(_) => (),
        }

        Ok(())
    }

    #[cfg(not(feature = "flutter"))]
    pub fn add(&mut self, circle: &CircleOr, tag: MemberTag, db: &PgpApp) -> anyhow::Result<()> {
        match self {
            CircleOr::Circle(ref mut c) => {
                let inner = c.blocking_write();
                inner.inner.members.insert(circle.handle());
                inner.update_digest()?;
                inner.to_db(&db.get_db())?;
            }
            CircleOr::App(ref mut a) => {
                let inner = a.blocking_write();

                match circle {
                    CircleOr::Circle(c) => inner.add_circle(&c.blocking_read(), tag)?,
                    CircleOr::App(a) => inner.add_app(&a.blocking_read(), tag)?,
                    CircleOr::User(u) => inner.add_user(&u.blocking_read(), tag)?,
                };
                inner.to_db(&db.get_db())?;
            }
            CircleOr::User(_) => (),
        }

        Ok(())
    }

    #[frb(sync)]
    pub fn id_hex(&self) -> String {
        match self {
            Self::App(a) => a.blocking_read().id_hex(),
            Self::Circle(s) => s.blocking_read().inner.id.fingerprint(),
            Self::User(u) => u.blocking_read().fingerprint(),
        }
    }

    pub fn to_db(&self, db: &SqliteDb) -> anyhow::Result<()> {
        match self {
            CircleOr::App(app) => app.blocking_read().to_db(db),
            CircleOr::Circle(circle) => circle.blocking_read().to_db(db),
            CircleOr::User(user) => user.blocking_read().to_db(db),
        }
    }

    fn get_parent_cache(members: &Vec<CircleWithMembers>) -> AppResult<ParentCache> {
        let mut out = BTreeMap::new();

        for member in members {
            out.insert(
                (
                    member.circle_type.clone(),
                    UserHandle::RawBytes(member.get_id()?),
                ),
                member,
            );
        }

        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CircleEntry {
    pub id: CircleHandle,
    pub content: Option<CircleOr>,
    pub tag: Option<MemberTag>,
}

impl CircleEntry {
    pub(crate) fn from_circle_or(circleor: CircleOr) -> Self {
        Self {
            id: circleor.handle(),
            content: Some(circleor),
            tag: None,
        }
    }

    pub(crate) fn from_circle_or_tag(circleor: CircleOr, tag: MemberTag) -> Self {
        Self {
            id: circleor.handle(),
            content: Some(circleor),
            tag: Some(tag),
        }
    }
}

impl CircleType {
    fn get_type_str(&self) -> &'_ str {
        match self {
            CircleType::App => "app",
            CircleType::Circle => "circle",
            CircleType::User => "user",
        }
    }

    fn get_type_u8(&self) -> u8 {
        match self {
            CircleType::User => 0,
            CircleType::Circle => 1,
            CircleType::App => 2,
        }
    }

    pub fn from_str(s: &str) -> anyhow::Result<CircleType> {
        match s {
            "app" => Ok(CircleType::App),
            "user" => Ok(CircleType::User),
            "circle" => Ok(CircleType::Circle),
            _ => Err(anyhow!(InternalErr::InvalidMemberTag)),
        }
    }
}

pub trait CircleLike {
    #[cfg(feature = "flutter")]
    fn iter_members(&self, sink: StreamSink<CircleEntry>);
    #[frb(sync)]
    fn get_member(&self, id: &CircleHandle) -> anyhow::Result<Option<CircleEntry>>;
    fn get_members(&self) -> Vec<CircleEntry>;
    fn verify(&self) -> anyhow::Result<bool>;
    #[frb(sync)]
    fn get_id(&self) -> Vec<u8>;
    #[frb(sync)]
    fn get_id_userhandle(&self) -> UserHandle;
    #[frb(sync)]
    fn get_type(&self) -> CircleType;
    fn insert(&self, db: &SqliteDb) -> anyhow::Result<()>;
    fn validate(&self) -> anyhow::Result<bool>;
    #[frb(sync)]
    fn handle(&self) -> CircleHandle;
    #[frb(sync)]
    fn get_owner(&self) -> Option<UserHandle>;
    #[frb(sync)]
    fn get_name(&self) -> String;
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[frb(non_opaque)]
pub enum CircleType {
    User,
    Circle,
    App,
}

// #[frb(opaque)]
// pub struct GenericCircle<'a>(Box<dyn CircleLike + Send + Sync + 'a>);

// impl<'a> GenericCircle<'a> {
//     pub fn new<T>(inner: T) -> GenericCircle<'a>
//     where
//         T: CircleLike + Send + Sync + 'a,
//     {
//         Self(Box::new(inner))
//     }
// }

impl<'a, T> CircleLike for &'a T
where
    T: CircleLike,
{
    #[frb(sync)]
    fn get_id(&self) -> Vec<u8> {
        (*self).get_id()
    }

    #[frb(sync)]
    fn get_id_userhandle(&self) -> UserHandle {
        (*self).get_id_userhandle()
    }

    #[frb(sync)]
    fn get_member(&self, id: &CircleHandle) -> anyhow::Result<Option<CircleEntry>> {
        (*self).get_member(id)
    }

    #[cfg(feature = "flutter")]
    fn iter_members(&self, sink: StreamSink<CircleEntry>) {
        (*self).iter_members(sink);
    }

    fn verify(&self) -> anyhow::Result<bool> {
        (*self).verify()
    }

    #[frb(sync)]
    fn get_type(&self) -> CircleType {
        (*self).get_type()
    }

    fn insert(&self, db: &SqliteDb) -> anyhow::Result<()> {
        (*self).insert(db)
    }

    fn get_members(&self) -> Vec<CircleEntry> {
        (*self).get_members()
    }

    fn validate(&self) -> anyhow::Result<bool> {
        (*self).validate()
    }

    #[frb(sync)]
    fn handle(&self) -> CircleHandle {
        (*self).handle()
    }

    #[frb(sync)]
    fn get_owner(&self) -> Option<UserHandle> {
        (*self).get_owner()
    }

    #[frb(sync)]
    fn get_name(&self) -> String {
        (*self).get_name()
    }
}

// impl<'a> CircleLike for GenericCircle<'a> {
//     #[frb(sync)]
//     fn get_id(&self) -> Vec<u8> {
//         self.0.get_id()
//     }

//     #[frb(sync)]
//     fn get_id_userhandle(&self) -> UserHandle {
//         self.0.get_id_userhandle()
//     }

//     #[frb(sync)]
//     fn get_member(&self, id: UserHandle) -> Option<CircleEntry> {
//         self.0.get_member(id)
//     }

//     fn iter_members(&self, sink: StreamSink<CircleEntry>) {
//         self.0.iter_members(sink);
//     }

//     fn verify(&self) -> anyhow::Result<bool> {
//         self.0.verify()
//     }

//     #[frb(sync)]
//     fn get_type(&self) -> CircleType {
//         self.0.get_type()
//     }

//     fn insert(&self, db: &SqliteDb) -> anyhow::Result<()> {
//         self.0.insert(db)
//     }

//     #[frb(sync)]
//     fn get_members(&self) -> Vec<CircleEntry> {
//         self.0.get_members()
//     }

//     fn validate(&self) -> anyhow::Result<bool> {
//         self.0.validate()
//     }
// }

impl std::io::Read for &CircleOr {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match *self {
            CircleOr::Circle(v) => {
                let n = v.blocking_read();
                let n = n.inner.id.as_bytes();
                buf[0..n.len()].copy_from_slice(n);
                Ok(0)
            }
            CircleOr::User(v) => {
                let n = v.blocking_read();
                let n = n.as_bytes();
                buf[0..n.len()].copy_from_slice(n);
                Ok(0)
            }
            CircleOr::App(v) => {
                let n = v.blocking_read();
                let n = n.inner.owner.as_bytes();
                buf[0..n.len()].copy_from_slice(n);
                Ok(0)
            }
        }
    }
}

impl CircleOr {
    // #[frb(sync)]
    // pub fn generic<'a>(&'a self) -> GenericCircle<'a> {
    //     match self {
    //         Self::App(ref app) => GenericCircle::new(app),
    //         Self::Circle(ref circle) => GenericCircle::new(circle),
    //         Self::User(ref user) => GenericCircle::new(user),
    //     }
    // }

    // pub(crate) fn into_userhandle(self) -> UserHandle {
    //     match self {
    //         CircleOr::Circle(Circle {
    //             inner: CircleInner { id, .. },
    //             ..
    //         }) => id,
    //         CircleOr::App(CircleApp { inner, .. }) => inner.owner,
    //         CircleOr::User(user) => user,
    //     }
    // }

    pub(crate) fn get_userhandle(&self) -> UserHandle {
        match self {
            CircleOr::Circle(circle) => circle.blocking_read().inner.id.clone(),
            CircleOr::App(app) => app.blocking_read().inner.owner.clone(),
            CircleOr::User(user) => user.blocking_read().clone(),
        }
    }

    pub(crate) fn as_read<'a>(&'a self) -> impl std::io::Read + 'a {
        self
    }

    #[cfg(not(feature = "flutter"))]
    pub(crate) fn from_user(user: UserHandle) -> Self {
        Self::User(user)
    }

    #[cfg(not(feature = "flutter"))]
    pub(crate) fn from_circle(circle: Circle) -> Self {
        Self::Circle(circle)
    }

    #[cfg(not(feature = "flutter"))]
    pub(crate) fn from_app(app: CircleApp) -> Self {
        Self::App(app)
    }

    #[cfg(feature = "flutter")]
    pub(crate) fn from_user(user: UserHandle) -> Self {
        Self::User(RustAutoOpaque::new(user))
    }

    #[cfg(feature = "flutter")]
    pub(crate) fn from_circle(circle: Circle) -> Self {
        Self::Circle(RustAutoOpaque::new(circle))
    }

    #[cfg(feature = "flutter")]
    pub(crate) fn from_app(app: CircleApp) -> Self {
        Self::App(RustAutoOpaque::new(app))
    }

    pub(crate) fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::Circle(v) => v.blocking_read().inner.id.as_bytes().to_owned(),
            Self::User(v) => v.blocking_read().as_bytes().to_owned(),
            Self::App(v) => v.blocking_read().inner.owner.as_bytes().to_owned(),
        }
    }
}

impl PgpApp {
    pub fn get_circles_for_parent(&self, parent: &CircleHandle) -> AppResult<Vec<CircleOr>> {
        let v = self
            .get_db()
            .get_circles_for_parent(&parent.id.fingerprint(), parent.circle_type.get_type_str())?;

        self.circles_from_db(v, true, Some(parent.clone()), false)
    }

    pub fn get_circle_by_id(&self, id: &CircleHandle) -> AppResult<Option<CircleOr>> {
        if id.circle_type == CircleType::User {
            let v = self.get_key_from_fingerprint(&id.id)?;
            return Ok(Some(CircleOr::from_cert(v.cert.fingerprint)));
        }

        let v = self
            .get_db()
            .get_circles_by_id(&id.id.fingerprint(), &id.circle_type.get_type_str())?;

        log::error!("v={v:#?}");
        log::debug!("id: {id:?} {}", id.circle_type.get_type_str());

        let out = self.circles_from_db(v, true, Some(id.clone()), false)?;
        log::debug!("out={out:?}");
        Ok(out.into_iter().find(|p| p.handle() == *id))
    }

    pub fn get_all_circle_ids(&self) -> AppResult<Vec<String>> {
        Ok(self
            .get_db()
            .get_all_circle_ids()?
            .into_iter()
            .map(|v| v.id)
            .collect())
    }
}

#[cfg(test)]
mod test {
    use crate::api::pgp::circles::CircleLike;
    use crate::api::{
        db::store::CertDao,
        pgp::{
            circles::{app::MemberTag, CircleOr},
            test_config, UserHandle,
        },
        PgpApp, PgpAppTrait,
    };

    #[test]
    fn user_store_read() {
        let app = PgpApp::create(test_config("app")).unwrap();

        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let id = v.fingerprint();
        let user = CircleOr::from_user(v);
        user.to_db(&app.pgp.db).unwrap();
        let out = app.pgp.db.get_circle_by_id(&id, "user").unwrap();
        assert!(!out.is_empty());
        let newcircle = app.circles_from_db(out, false, None, false).unwrap();
        assert!(newcircle.is_empty());
        //assert_eq!(user, newcircle[0]);
    }

    #[test]
    fn get_circle_roots() {
        let app = PgpApp::create(test_config("app")).unwrap();

        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let user = CircleOr::from_user(v);
        user.to_db(&app.pgp.db).unwrap();
        let out = app.pgp.db.get_circle_roots().unwrap();
        assert!(!out.is_empty());
        let newcircle = app.circles_from_db(out, false, None, false).unwrap();
        assert!(newcircle.is_empty());
        //assert_eq!(user, newcircle[0]);
    }

    #[test]
    fn circle_store_read() {
        let app = PgpApp::create(test_config("app")).unwrap();

        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let user = CircleOr::from_user(v);
        user.to_db(&app.pgp.db).unwrap();
        let circle = app.create_circle(vec![user]).unwrap();
        let circle = CircleOr::from_circle(circle);
        circle.to_db(&app.pgp.db).unwrap();

        let out = app.pgp.db.get_circles_join().unwrap();
        log::debug!("{out:?}");
        //   let out = app.pgp.db.get_circle_by_id(&id).unwrap();

        assert_eq!(out.len(), 2);

        let newcircle = app.circles_from_db(out, false, None, false).unwrap();
        assert!(!newcircle.is_empty());
        assert_eq!(newcircle.len(), 1);
        assert_eq!(circle, newcircle[0]);
    }

    #[test]
    fn app_store_read() {
        let app = PgpApp::create(test_config("app")).unwrap();
        let key = app
            .generate_key("test@example.com".to_owned())
            .generate()
            .unwrap();
        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let u = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854037").unwrap();

        let mut circle = app
            .create_app(&key.cert.fingerprint, "test".to_owned())
            .unwrap();
        circle.add_user(&v, MemberTag::Merge).unwrap();
        circle.add_user(&u, MemberTag::Merge).unwrap();
        let circle = CircleOr::from_app(circle);

        circle.to_db(&app.pgp.db).unwrap();

        let out = app.pgp.db.get_circles_join().unwrap();
        log::debug!("{out:?}");
        // let out = app.pgp.db.get_circle_by_id(&id).unwrap();

        assert_eq!(out.len(), 3);

        let newcircle = app.circles_from_db(out, false, None, false).unwrap();
        assert!(!newcircle.is_empty());
        assert_eq!(newcircle.len(), 1);
        assert_eq!(circle.get_members(), newcircle[0].get_members());
    }

    #[test]
    fn get_parent() {
        let app = PgpApp::create(test_config("app")).unwrap();
        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let u = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854037").unwrap();
        let v = CircleOr::from_user(v.clone());
        let u = CircleOr::from_user(u.clone());
        u.to_db(&app.pgp.db).unwrap();
        v.to_db(&app.pgp.db).unwrap();
        let childcircle = app.create_circle(vec![]).unwrap();

        let childcircle = CircleOr::from_circle(childcircle);

        let circle = app.create_circle(vec![childcircle.clone()]).unwrap();
        let circle = CircleOr::from_circle(circle);

        let singledecoy = app.create_circle(vec![]).unwrap();
        let singledecoy = CircleOr::from_circle(singledecoy);

        let parent = app
            .create_circle(vec![circle.clone(), singledecoy.clone()])
            .unwrap();
        let decoy = app.create_circle(vec![v, u]).unwrap();

        let decoy = CircleOr::from_circle(decoy);

        let parent = CircleOr::from_circle(parent);

        singledecoy.to_db(&app.pgp.db).unwrap();
        circle.to_db(&app.pgp.db).unwrap();

        childcircle.to_db(&app.pgp.db).unwrap();

        parent.to_db(&app.pgp.db).unwrap();
        decoy.to_db(&app.pgp.db).unwrap();

        log::debug!("{:?}", parent.handle());
        for (name, circle) in [
            ("circle", &circle),
            ("childcircle", &childcircle),
            ("parent", &parent),
            ("decoy", &decoy),
        ] {
            log::debug!("circle={name}, id={}", circle.id_hex());
        }
        for (name, circle) in [
            ("circle", circle),
            ("childcircle", childcircle),
            ("parent", parent),
            ("decoy", decoy),
        ] {
            log::debug!("testing {name}: {} {:?}", circle.id_hex(), circle.handle());
            let out = app.get_circle_by_id(&circle.handle()).unwrap();

            assert!(out.is_some());
        }
    }

    #[test]
    fn get_parent_multiple() {
        let app = PgpApp::create(test_config("app")).unwrap();

        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let v = CircleOr::from_user(v.clone());
        v.to_db(&app.pgp.db).unwrap();
        let dummy = app.create_circle(vec![v]).unwrap();
        let dummy = CircleOr::from_circle(dummy);

        let circle = app.create_circle(vec![dummy.clone()]).unwrap();
        let circle = CircleOr::from_circle(circle);

        let parent = app.create_circle(vec![circle.clone()]).unwrap();

        let parent = CircleOr::from_circle(parent);
        dummy.to_db(&app.pgp.db).unwrap();
        circle.to_db(&app.pgp.db).unwrap();
        parent.to_db(&app.pgp.db).unwrap();

        log::debug!("{:?}", parent.handle());
        for (name, circle) in [("circle", &circle), ("parent", &parent), ("dummy", &dummy)] {
            log::debug!("circle={name}, id={}", circle.id_hex());
        }
        for (name, circle) in [("circle", circle), ("parent", parent)] {
            let out = app.get_circle_by_id(&circle.handle()).unwrap();
            log::debug!("testing {name}: {} {:?}", circle.id_hex(), circle.handle());
            assert!(!out.unwrap().get_members().is_empty());
        }
    }

    #[test]
    fn get_parent_recursive() {
        let app = PgpApp::create(test_config("app")).unwrap();

        let dummy = app.create_circle(vec![]).unwrap();
        let mut dummy = CircleOr::from_circle(dummy);

        let circle = app.create_circle(vec![dummy.clone()]).unwrap();
        let circle = CircleOr::from_circle(circle);

        let parent = app.create_circle(vec![circle.clone()]).unwrap();

        let parent = CircleOr::from_circle(parent);

        dummy.to_db(&app.pgp.db).unwrap();
        circle.to_db(&app.pgp.db).unwrap();
        dummy.add(&circle, MemberTag::Merge, &app).unwrap();
        parent.to_db(&app.pgp.db).unwrap();

        log::debug!("{:?}", parent.handle());
        for (name, circle) in [("circle", &circle), ("parent", &parent), ("dummy", &dummy)] {
            log::debug!("circle={name}, id={}", circle.id_hex());
        }
        for (name, circle) in [("circle", circle), ("parent", parent)] {
            let out = app.get_circle_by_id(&circle.handle()).unwrap();
            log::debug!("testing {name}: {} {:?}", circle.id_hex(), circle.handle());
            assert!(!out.unwrap().get_members().is_empty());
        }
    }

    /// The flutter CircleOr has a handwritten Serialize impl, the non-flutter one derives it.
    /// Both must produce the same json.
    #[cfg(feature = "flutter")]
    #[test]
    fn circle_or_json_matches_non_flutter() {
        use crate::circles::CircleOr as PlainCircleOr;

        let app = PgpApp::create(test_config("app")).unwrap();
        let owner = app
            .generate_key("test@example.com".to_owned())
            .generate()
            .unwrap()
            .cert
            .fingerprint;

        let user = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let circle = app
            .create_circle_signed(owner.clone(), vec![CircleOr::from_user(user.clone())])
            .unwrap();
        let empty_app = app.create_app(&owner, "empty".to_owned()).unwrap();
        let mut circle_app = app.create_app(&owner, "test".to_owned()).unwrap();
        circle_app.add_user(&user, MemberTag::Merge).unwrap();
        circle_app
            .add_circle(&circle, MemberTag::Overwrite)
            .unwrap();
        circle_app.add_user(&owner, MemberTag::Delete).unwrap();
        assert_eq!(circle_app.inner.children.len(), 3);

        for (variant, flutter, plain) in [
            (
                "User",
                CircleOr::from_user(user.clone()),
                PlainCircleOr::User(user),
            ),
            (
                "Circle",
                CircleOr::from_circle(circle.clone()),
                PlainCircleOr::Circle(circle),
            ),
            (
                "empty App",
                CircleOr::from_app(empty_app.clone()),
                PlainCircleOr::App(empty_app),
            ),
            (
                "App",
                CircleOr::from_app(circle_app.clone()),
                PlainCircleOr::App(circle_app),
            ),
        ] {
            let flutter = serde_json::to_string(&flutter).unwrap();
            let plain = serde_json::to_string(&plain).unwrap();
            assert_eq!(flutter, plain, "{variant} json differs");
        }
    }

    #[test]
    fn app_children_json_round_trip() {
        use crate::api::pgp::circles::app::CircleAppInner;

        let app = PgpApp::create(test_config("app")).unwrap();
        let owner = app
            .generate_key("test@example.com".to_owned())
            .generate()
            .unwrap()
            .cert
            .fingerprint;
        let v = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854036").unwrap();
        let u = UserHandle::from_hex("9FCF6558AC4927F1E7A43D80317375B449854037").unwrap();

        let mut circle_app = app.create_app(&owner, "test".to_owned()).unwrap();
        circle_app.add_user(&v, MemberTag::Merge).unwrap();
        circle_app.add_user(&u, MemberTag::Delete).unwrap();

        let json = serde_json::to_string(&circle_app.inner).unwrap();
        let out: CircleAppInner = serde_json::from_str(&json).unwrap();
        assert_eq!(out.children.len(), 2);
        assert_eq!(out.children, circle_app.inner.children);
        assert_eq!(out.name, circle_app.inner.name);
        assert_eq!(out.sig, circle_app.inner.sig);
        assert_eq!(
            out.owner.fingerprint(),
            circle_app.inner.owner.fingerprint()
        );
    }
}
