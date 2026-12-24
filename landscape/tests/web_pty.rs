#![cfg(target_os = "linux")]

/// Keep the lifecycle checks in one integration test so other tests cannot skew process-wide counts.
mod sys_service {
    use landscape::sys_service::web_pty::{LandscapePtyService, LandscapePtySession};
    use landscape_common::system::pty::{
        LandscapePtyConfig, LandscapePtySize, PtyInMessage, PtyOutMessage, SessionChannel,
    };
    use std::{
        fs,
        io::{self, Write},
        os::fd::AsRawFd,
        path::{Path, PathBuf},
        process,
        sync::mpsc,
        thread,
        time::Duration,
    };
    use tokio::time::{sleep, timeout};

    const DEADLINE: Duration = Duration::from_secs(5);

    fn resources() -> (usize, usize) {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let threads = status.lines().find_map(|line| line.strip_prefix("Threads:")).unwrap();
        // Exclude the directory FD opened by read_dir itself.
        let fds = fs::read_dir("/proc/self/fd").unwrap().count() - 1;
        (threads.trim().parse().unwrap(), fds)
    }

    async fn wait_for_cleanup(process: &Path, baseline: (usize, usize)) {
        // A zombie still has a /proc entry.
        while process.try_exists().unwrap() || resources() != baseline {
            sleep(Duration::from_millis(5)).await;
        }
    }

    async fn send(channel: &SessionChannel, command: &str) {
        let data = Box::new(command.as_bytes().to_vec());
        channel.input_events.send(PtyInMessage::Data { data }).await.unwrap();
    }

    // Match a complete line of command output, not the terminal's input echo.
    async fn read_marker(channel: &mut SessionChannel, marker: &str) -> String {
        let mut output = Vec::new();
        timeout(DEADLINE, async {
            loop {
                let PtyOutMessage::Data { data } = channel.out_events.recv().await.unwrap() else {
                    panic!("shell exited before reporting {marker}");
                };
                output.extend_from_slice(&data);
                let text = String::from_utf8_lossy(&output);
                let Some((complete, _)) = text.rsplit_once('\n') else { continue };
                if let Some(line) = complete.lines().find_map(|line| line.strip_prefix(marker)) {
                    return line.trim().to_string();
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {marker}"))
    }

    #[derive(Debug, Clone, Copy)]
    enum End {
        Disconnect,
        IgnoreHangup,
        DisconnectWithHeldSlave,
        CancelWithHeldSlave,
        ExitWithHeldSlave,
        HangupDuringWrite,
        Exit,
    }

    async fn idle_shell(end: End) -> (LandscapePtySession, SessionChannel, PathBuf) {
        let config = LandscapePtyConfig { shell: "/bin/sh".into(), ..Default::default() };
        let (session, mut channel) = LandscapePtySession::new_with_channel(config).unwrap();
        let size = LandscapePtySize {
            rows: 37,
            cols: 97,
            pixel_width: 0,
            pixel_height: 0,
        };
        channel.input_events.send(PtyInMessage::Size { size }).await.unwrap();
        if matches!(end, End::IgnoreHangup) {
            send(&channel, "trap '' HUP; stty eof undef && printf '\\nEOF disabled\\n'\n").await;
            assert_eq!(read_marker(&mut channel, "EOF ").await, "disabled");
        }
        send(&channel, "printf '\\nREADY %s %s %s\\n' \"$$\" \"$-\" \"$(stty size)\"\n").await;
        let ready = read_marker(&mut channel, "READY ").await;
        let mut fields = ready.split_whitespace();
        let pid = fields.next().unwrap().parse::<u32>().unwrap();
        assert!(fields.next().unwrap().contains('i'), "shell was not interactive");
        assert_eq!(fields.collect::<Vec<_>>(), ["37", "97"]);
        let process = PathBuf::from(format!("/proc/{pid}"));
        assert!(process.try_exists().unwrap());
        (session, channel, process)
    }

    async fn stall_pty(channel: &mut SessionChannel, pipe: &io::PipeReader) -> PathBuf {
        // The background shell keeps stdout on the slave but waits on our pipe.
        // Closing the test's writer releases it even if an assertion panics.
        let command = format!(
            "stty raw -echo || exit 1; \
             sh -c 'trap \"\" HUP; printf \"\\nHOLDER %s\\n\" \"$$\"; read done' \
             </proc/{}/fd/{} & wait; exit\n",
            process::id(),
            pipe.as_raw_fd()
        );
        send(channel, &command).await;
        let pid: u32 = read_marker(channel, "HOLDER ").await.parse().unwrap();
        let slave = PathBuf::from(format!("/proc/{pid}/fd/1"));
        assert!(slave.read_link().unwrap().starts_with("/dev/pts"));

        // Neither process reads the terminal. Wait until the writer has taken a
        // payload much larger than the terminal buffer and stalled on the write.
        send(channel, &"x".repeat(1024 * 1024)).await;
        timeout(DEADLINE, async {
            while channel.input_events.capacity() != channel.input_events.max_capacity() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("writer did not start the large write");
        slave
    }

    #[test]
    fn web_pty_disconnect_and_normal_exit_reap_the_shell_and_release_resources() {
        // A spinning PTY write would also prevent Tokio's own timers from firing.
        let (finished, watchdog) = mpsc::channel();
        let worker = thread::spawn(move || {
            run_cases();
            let _ = finished.send(());
        });
        if let Err(mpsc::RecvTimeoutError::Timeout) = watchdog.recv_timeout(Duration::from_secs(15))
        {
            panic!("PTY runtime stopped making progress");
        }
        worker.join().unwrap();
    }

    #[tokio::main(flavor = "current_thread")]
    async fn run_cases() {
        // Hangup makes both read and write ready. Exercise both select! orders.
        let cases = std::iter::repeat_n(End::HangupDuringWrite, 10)
            .chain(std::iter::repeat_n(End::Disconnect, 20))
            .chain([
                End::IgnoreHangup,
                End::Exit,
                End::DisconnectWithHeldSlave,
                End::CancelWithHeldSlave,
                End::ExitWithHeldSlave,
            ]);
        for end in cases {
            let mut pipe = matches!(
                end,
                End::DisconnectWithHeldSlave
                    | End::CancelWithHeldSlave
                    | End::ExitWithHeldSlave
                    | End::HangupDuringWrite
            )
            .then(|| io::pipe().unwrap());
            let baseline = resources();
            let (session, mut channel, process) = idle_shell(end).await;
            let holder = match &pipe {
                Some((reader, _)) => Some(stall_pty(&mut channel, reader).await),
                None => None,
            };
            let live = resources();
            // Retain both channel handles just as the WebSocket task does during teardown.
            // On normal exit even the session remains live until the checks are complete.
            match end {
                End::Disconnect | End::IgnoreHangup | End::DisconnectWithHeldSlave => drop(session),
                End::CancelWithHeldSlave => session.cancel.cancel(),
                End::ExitWithHeldSlave => {
                    // Exit must also overtake ordinary input queued behind the stalled write.
                    send(&channel, "queued").await;
                    channel.input_events.try_send(PtyInMessage::Exit).unwrap();
                }
                End::HangupDuringWrite => {
                    // Release the holder and let the waiting shell exit, closing the
                    // last slave without reading any of the saturated master input.
                    pipe.as_mut().unwrap().1.write_all(b"done\n").unwrap();
                }
                End::Exit => send(&channel, "exit\n").await,
            }
            let deadline = if matches!(end, End::ExitWithHeldSlave | End::HangupDuringWrite) {
                Duration::from_millis(500)
            } else {
                DEADLINE
            };
            timeout(deadline, async {
                while let PtyOutMessage::Data { .. } = channel.out_events.recv().await.unwrap() {}
                channel.input_events.closed().await;
                wait_for_cleanup(&process, baseline).await;
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{end:?}: {process:?} present={}, threads/FDs {baseline:?} -> {live:?} -> {:?}",
                    process.try_exists().unwrap(),
                    resources()
                )
            });
            if std::env::var_os("LANDSCAPE_PTY_TEST_STATS").is_some() {
                eprintln!(
                    "{end:?}: {process:?} reaped, threads/FDs {baseline:?} -> {live:?} -> {:?}",
                    resources()
                );
            }
            if let Some(slave) = holder {
                if matches!(end, End::HangupDuringWrite) {
                    assert!(slave.read_link().is_err(), "the last slave must have closed");
                    continue;
                }
                assert!(slave.read_link().is_ok(), "the background child must outlive PTY cleanup");
                drop(pipe);
                timeout(DEADLINE, async {
                    while slave.read_link().is_ok() {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("background child did not release the slave");
            }
        }
        delayed_subscription().await;
        ctrl_c_and_sigpipe().await;
        service_disconnect("streaming", "while :; do printf '\\nREADY %s\\n' \"$$\"; done\n").await;
        // Block in the shell builtin so no later prompt or output can reveal a disconnect.
        service_disconnect("idle", "printf '\\nREADY %s\\n' \"$$\"; read -r unused\n").await;
    }

    async fn ctrl_c_and_sigpipe() {
        let baseline = resources();
        let (session, mut channel, process) = idle_shell(End::Exit).await;

        // Start a foreground sleep, interrupt it with Ctrl+C (0x03), and verify
        // the shell stays alive and executes the next command.
        send(&channel, "sh -c 'printf \"\\nSLEEPING\\n\"; exec sleep 30'\n").await;
        assert_eq!(read_marker(&mut channel, "SLEEPING").await, "");
        send(&channel, "\x03").await;
        // Wait briefly so the TTY line discipline processes VINTR and flushes
        // before sending the next command.
        sleep(Duration::from_millis(100)).await;
        send(&channel, "printf '\\nALIVE\\n'\n").await;
        assert_eq!(read_marker(&mut channel, "ALIVE").await, "");

        // Verify SIGPIPE was reset to SIG_DFL so a broken pipeline terminates promptly.
        send(&channel, "yes | head -n 1 >/dev/null; printf '\\nPIPE_OK\\n'\n").await;
        assert_eq!(read_marker(&mut channel, "PIPE_OK").await, "");

        send(&channel, "exit\n").await;
        timeout(DEADLINE, async {
            while let PtyOutMessage::Data { .. } = channel.out_events.recv().await.unwrap() {}
            channel.input_events.closed().await;
            wait_for_cleanup(&process, baseline).await;
        })
        .await
        .expect("ctrl_c_and_sigpipe shell did not exit cleanly");
        drop(session);
    }

    async fn delayed_subscription() {
        let baseline = resources();
        let config = LandscapePtyConfig { shell: "/bin/sh".into(), ..Default::default() };
        let session = LandscapePtySession::new(config).await.unwrap();
        // Let the PTY reader consume the interactive shell prompt with no subscribers.
        sleep(Duration::from_millis(100)).await;
        assert!(!session.cancel.is_cancelled(), "standalone shell exited before subscription");
        let mut channel = SessionChannel {
            out_events: session.out_events.subscribe(),
            input_events: session.input_events.clone(),
        };
        let process = shell_process(&mut channel, "printf '\\nREADY %s\\n' \"$$\"\n").await;
        drop(session);
        timeout(DEADLINE, wait_for_cleanup(&process, baseline))
            .await
            .expect("dropping the standalone session did not clean up the shell");
    }

    async fn shell_process(channel: &mut SessionChannel, command: &str) -> PathBuf {
        send(channel, command).await;
        let pid: u32 = read_marker(channel, "READY ").await.parse().unwrap();
        let process = PathBuf::from(format!("/proc/{pid}"));
        assert!(process.try_exists().unwrap());
        process
    }

    async fn service_disconnect(name: &str, command: &str) {
        let service = LandscapePtyService::new();
        let baseline = resources();
        let config = LandscapePtyConfig { shell: "/bin/sh".into(), ..Default::default() };
        let mut channel = service.new_session(name.into(), config).await.unwrap();
        let process = shell_process(&mut channel, command).await;
        let live = resources();
        drop(channel);

        timeout(Duration::from_millis(500), wait_for_cleanup(&process, baseline))
            .await
            .unwrap_or_else(|_| panic!("service kept the {name} shell or its resources alive"));
        if std::env::var_os("LANDSCAPE_PTY_TEST_STATS").is_some() {
            eprintln!(
                "ServiceDisconnect ({name}): {process:?} reaped, threads/FDs {baseline:?} -> {live:?} -> {:?}",
                resources()
            );
        }
        drop(service);
    }
}
