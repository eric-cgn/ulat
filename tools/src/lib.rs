//! The ulat daemons, each a module with its own `main` (src/bin/ has the programs):
//! ulat-macipd (a MacIP gateway), ulat-lwd (a LaserWriter that makes PDFs) and
//! ulat-afpd (an AppleShare server).

pub mod lwd;
pub mod macipd;
pub mod afpd;
