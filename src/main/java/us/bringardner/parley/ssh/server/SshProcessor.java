package us.bringardner.parley.ssh.server;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;

import us.bringardner.parley.core.hub.HubConnection;
import us.bringardner.parley.net.nio.FrameHubDecoder;
import us.bringardner.parley.net.server.HubNioConnection;
import us.bringardner.parley.net.IConnection;
import us.bringardner.parley.net.nio.LineFrameDecoder;
import us.bringardner.parley.net.server.AbstractEventProcessor;
import us.bringardner.parley.net.server.CloseReason;

/** One connection of an {@link SshServer}: passes the hub's events to its {@link ServerSession}. */
final class SshProcessor extends AbstractEventProcessor {

	private static final long serialVersionUID = 1L;

	/** The longest identification line */
	private static final int MAX_VERSION_LINE = 1024;

	private transient ServerSession ssh;
	private transient HubNioConnection nio;

	@FunctionalInterface
	private interface Event {
		void run() throws Exception;
	}

	@Override
	public void setConnection(IConnection connection) {
		super.setConnection(connection);
		HubConnection hub = getHubConnection();
		ssh = new ServerSession((SshServer) getServer());
		nio = new HubNioConnection(hub, this, ssh);
		// the identification line; the transport then switches to its packet decoder
		nio.setDecoder(new LineFrameDecoder(MAX_VERSION_LINE));
	}

	@Override
	public void onConnect(HubConnection connection) {
		run(() -> ssh.onConnect(nio));
	}

	@Override
	public void onMessage(HubConnection connection, Object message) {
		if( message != FrameHubDecoder.NOTHING ) {
			ByteBuffer frame = (ByteBuffer) message;
			nio.received(frame.remaining());
			run(() -> ssh.onMessage(nio, frame));
		}
	}

	@Override
	public void onIdle(HubConnection connection) {
		run(() -> ssh.onIdle(nio));
	}

	@Override
	public void onDeadline(HubConnection connection) {
		run(() -> ssh.onDeadline(nio));
	}

	/** SSH's login time limit: the session disconnects, saying why */
	@Override
	public void onLoginTimeLimit(HubConnection connection) {
		run(() -> ssh.onDeadline(nio));
	}

	@Override
	public void onTooManyLoginFailures(HubConnection connection) {
		run(() -> ssh.onTooManyLoginFailures(nio));
	}

	@Override
	public void onError(HubConnection connection, Throwable error) {
		ssh.onError(nio, error instanceof UncheckedIOException ? error.getCause() : error);
	}

	@Override
	public void onClose(HubConnection connection) {
		ssh.onClose(nio);
	}

	/** SSH says goodbye itself (a DISCONNECT message), there is no line to write */
	@Override
	public void replyClosing(CloseReason reason) throws IOException {
	}

	/** An event that fails closes the connection */
	private void run(Event event) {
		try {
			event.run();
		} catch (Exception e) {
			logDebug("Closing "+nio, e);
			ssh.onError(nio, e);
			nio.close();
		}
	}
}
