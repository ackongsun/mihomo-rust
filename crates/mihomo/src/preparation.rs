//! Cooperative preparation cancellation, distinct from an IO interruption.
use std::{error::Error, fmt, io};
use tokio::sync::watch;

#[derive(Debug)]
struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("runtime preparation cancelled")
    }
}

impl Error for Cancelled {}

pub(crate) fn check_stopped(stopped: &watch::Receiver<bool>) -> io::Result<()> {
    if *stopped.borrow() || stopped.has_changed().is_err() {
        Err(io::Error::new(io::ErrorKind::Interrupted, Cancelled))
    } else {
        Ok(())
    }
}

pub(crate) fn is_cancelled(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(is_cancelled_io)
    })
}

pub(crate) fn is_cancelled_io(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Cancelled>())
}

pub(crate) async fn cancelled(stopped: &mut watch::Receiver<bool>) -> io::Error {
    loop {
        if let Err(error) = check_stopped(stopped) {
            return error;
        }
        let _ = stopped.changed().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_stop_and_owner_disappearance_are_cancelled_but_io_interruptions_are_errors() {
        let (stop, stopped) = watch::channel(false);
        check_stopped(&stopped).unwrap();
        stop.send(true).unwrap();
        let error = anyhow::Error::new(check_stopped(&stopped).unwrap_err())
            .context("preparing required resources");
        assert!(is_cancelled(&error));
        let io_error =
            anyhow::Error::new(io::Error::new(io::ErrorKind::Interrupted, "IO interrupted"));
        assert!(!is_cancelled(&io_error));

        let (stop, stopped) = watch::channel(false);
        drop(stop);
        assert!(is_cancelled(&anyhow::Error::new(
            check_stopped(&stopped).unwrap_err()
        )));
    }

    #[tokio::test]
    async fn false_notifications_do_not_cancel_an_active_waiter() {
        let (stop, mut stopped) = watch::channel(false);
        let waiting = cancelled(&mut stopped);
        tokio::pin!(waiting);
        stop.send(false).unwrap();
        tokio::select! {
            biased;
            error = &mut waiting => panic!("false notification cancelled preparation: {error}"),
            _ = tokio::task::yield_now() => {}
        }
        drop(stop);
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .unwrap();
        assert!(is_cancelled_io(&error));
    }
}
