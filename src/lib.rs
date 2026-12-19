//! A freestanding network stack. The host owns devices, buffers, and time.
#![no_std]
#![forbid(unsafe_code)]

/// An Ethernet controller or a pair of queues provided by the embedding OS.
/// A packet is an Ethernet frame without its preamble or frame check sequence.
pub trait Device {
    /// Return whether a whole packet could be queued. Never block.
    fn transmit(&mut self, frame: &[u8]) -> bool;
    /// Return the length of one received packet, or None if the queue is empty.
    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize>;
}
