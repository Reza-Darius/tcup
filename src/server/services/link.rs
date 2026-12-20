use std::net::Ipv4Addr;

use crate::{
    eth::Mac,
    utils::packet::{ETH, NetworkService, Packet},
};

pub trait LinkService {
    type Handle: NetworkService<Packet<ETH>> + Clone + Send;

    fn sender(&self) -> Self::Handle;
    fn recv(&mut self) -> impl std::future::Future<Output = Packet<ETH>> + Send + 'static;

    fn addr(&self) -> Option<Ipv4Addr>;
    fn mac(&self) -> Mac;
}
