use crate::api::pgp::{
    circles::{app::CircleApp, circle::Circle},
    UserHandle,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub enum CircleOr {
    Circle(Circle),
    User(UserHandle),
    App(CircleApp),
}
