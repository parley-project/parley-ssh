package us.bringardner.parley.ssh.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import javax.net.ssl.SSLSession;

import us.bringardner.parley.core.hub.HubConnection;
import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.iam.Credential;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.ProtectedResource;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.net.nio.IFrameDecoder;
import us.bringardner.parley.net.nio.INioConnection;
import us.bringardner.parley.net.nio.INioHandler;
import us.bringardner.parley.net.nio.NioServer;
import us.bringardner.parley.net.server.SessionState;

/**
 * A hub connection as the {@link INioConnection} that {@link ServerSession} (and the transport it shares
 * with the SSH client) is written to. The session, the login and the permissions are the processor's.
 */
final class SshHubConnection implements INioConnection {

	private final HubConnection hub;
	private final SshProcessor processor;
	private final INioHandler handler;
	private final Map<String, Object> attributes = new ConcurrentHashMap<String, Object>();
	private final AtomicLong bytesIn = new AtomicLong();
	private final AtomicLong bytesOut = new AtomicLong();
	private final long connectTime = System.currentTimeMillis();
	private volatile long lastReadTime = connectTime;
	private volatile long lastWriteTime = connectTime;
	private volatile IFrameDecoder decoder;

	SshHubConnection(HubConnection hub, SshProcessor processor, INioHandler handler) {
		this.hub = hub;
		this.processor = processor;
		this.handler = handler;
	}

	/** A frame of this many bytes was read */
	void received(int length) {
		bytesIn.addAndGet(length);
		lastReadTime = System.currentTimeMillis();
	}

	@Override
	public long getId() {
		return hub.getId();
	}

	@Override
	public SocketAddress getRemoteAddress() {
		return processor.getRemoteAddress();
	}

	@Override
	public SocketAddress getLocalAddress() {
		return new InetSocketAddress(hub.getLocalHost(), hub.getLocalPort());
	}

	@Override
	public boolean isOpen() {
		return hub.isOpen();
	}

	@Override
	public boolean isClientMode() {
		return false;
	}

	/** @return null: there is no NioServer. {@link #checkPermission} and the logins ask the processor */
	@Override
	public NioServer getServer() {
		return null;
	}

	@Override
	public INioHandler getHandler() {
		return handler;
	}

	@Override
	public void write(ByteBuffer data) throws IOException {
		byte[] bytes = new byte[data.remaining()];
		data.get(bytes);
		if( bytes.length > 0 ) {
			hub.write(bytes);
			bytesOut.addAndGet(bytes.length);
			lastWriteTime = System.currentTimeMillis();
		}
	}

	@Override
	public long getPendingWriteBytes() {
		return hub.getPendingBytes();
	}

	@Override
	public void close() {
		hub.close();
	}

	@Override
	public void closeAfterFlush() {
		hub.closeAfterFlush();
	}

	@Override
	public void pauseReading() {
		hub.pauseReading();
	}

	@Override
	public void resumeReading() {
		hub.resumeReading();
	}

	@Override
	public boolean isReadingPaused() {
		return hub.isReadingPaused();
	}

	@Override
	public void startTls() {
		throw new UnsupportedOperationException("SSH encrypts itself");
	}

	@Override
	public void stopTls() {
		throw new UnsupportedOperationException("SSH encrypts itself");
	}

	@Override
	public boolean isSecure() {
		return hub.isSecure();
	}

	@Override
	public SSLSession getSslSession() {
		return null;
	}

	@Override
	public IFrameDecoder getDecoder() {
		return decoder;
	}

	@Override
	public void setDecoder(IFrameDecoder decoder) {
		this.decoder = decoder;
		hub.setDecoder(new FrameHubDecoder(decoder));
	}

	@Override
	public Object getAttribute(String name) {
		return name == null ? null : attributes.get(name);
	}

	@Override
	public void setAttribute(String name, Object value) {
		if( name == null ) {
			return;
		}
		if( value == null ) {
			attributes.remove(name);
		} else {
			attributes.put(name, value);
		}
	}

	@Override
	public Object removeAttribute(String name) {
		return name == null ? null : attributes.remove(name);
	}

	@Override
	public Map<String, Object> getAttributes() {
		return attributes;
	}

	@Override
	public void setDeadline(long milliSeconds) {
		hub.setDeadline(milliSeconds > 0 ? System.currentTimeMillis()+milliSeconds : 0);
	}

	@Override
	public long getDeadline() {
		return hub.getDeadline();
	}

	@Override
	public long getBytesIn() {
		return bytesIn.get();
	}

	@Override
	public long getBytesOut() {
		return bytesOut.get();
	}

	@Override
	public long getConnectTime() {
		return connectTime;
	}

	@Override
	public long getLastReadTime() {
		return lastReadTime;
	}

	@Override
	public long getLastWriteTime() {
		return lastWriteTime;
	}

	@Override
	public SessionState getSession() {
		return processor.getSession();
	}

	@Override
	public Requester getRequester() {
		return processor.getRequester();
	}

	@Override
	public ParleyPrincipal getPrincipal() {
		return processor.getPrincipal();
	}

	@Override
	public AuthenticationResult authenticate(Credential credential) {
		return processor.authenticate(credential);
	}

	@Override
	public AuthenticationResult refuseLogin(String reason) {
		return processor.refuseLogin(reason);
	}

	@Override
	public boolean isTooManyLoginFailures() {
		return processor.isTooManyLoginFailures();
	}

	@Override
	public void logout() {
		processor.logout();
	}

	@Override
	public AuthorizationResult checkPermission(ParleyPermission needed, ProtectedResource resource) {
		return processor.checkPermission(needed, resource);
	}

	@Override
	public String toString() {
		return hub.toString();
	}
}
