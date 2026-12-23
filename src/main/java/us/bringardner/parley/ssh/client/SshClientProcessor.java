/**
 * <PRE>
 * 
 * Copyright Tony Bringardner 1998, 2026 <A href="http://bringardner.com/tony">Tony Bringardner</A>
 * 
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *   
 *   
 *	@author Tony Bringardner   
 *
 *
 * ~version~V000.00.01-V000.00.00-
 */
package us.bringardner.parley.ssh.client;

import java.io.UncheckedIOException;
import java.nio.ByteBuffer;

import us.bringardner.parley.core.BaseObject;
import us.bringardner.parley.core.hub.HubConnection;
import us.bringardner.parley.core.hub.HubProcessor;
import us.bringardner.parley.net.nio.FrameHubDecoder;
import us.bringardner.parley.net.nio.LineFrameDecoder;
import us.bringardner.parley.net.server.HubNioConnection;

/** Passes the hub's events for one connection to its {@link ClientSession} */
class SshClientProcessor extends BaseObject implements HubProcessor {

	private static final long serialVersionUID = 1L;

	/** The longest identification line */
	private static final int MAX_VERSION_LINE = 1024;

	private final transient ClientSession session;
	private final transient HubNioConnection nio;
	private final long idleMillis;

	@FunctionalInterface
	private interface Event {
		void run() throws Exception;
	}

	SshClientProcessor(HubConnection connection, ClientSession session, long idleMillis) {
		this.session = session;
		this.idleMillis = idleMillis;
		this.nio = new HubNioConnection(connection, session);
	}

	@Override
	public void onConnect(HubConnection connection) {
		// the identification line; the transport then switches to its packet decoder
		nio.setDecoder(new LineFrameDecoder(MAX_VERSION_LINE));
		if( idleMillis > 0 ) {
			connection.setIdleTimeout(idleMillis);
		}
		run(() -> session.onConnect(nio));
	}

	@Override
	public void onMessage(HubConnection connection, Object message) {
		if( message != FrameHubDecoder.NOTHING ) {
			ByteBuffer frame = (ByteBuffer) message;
			nio.received(frame.remaining());
			run(() -> session.onMessage(nio, frame));
		}
	}

	@Override
	public void onIdle(HubConnection connection) {
		run(() -> session.onIdle(nio));
	}

	@Override
	public void onDeadline(HubConnection connection) {
		run(() -> session.onDeadline(nio));
	}

	@Override
	public void onError(HubConnection connection, Throwable error) {
		session.onError(nio, error instanceof UncheckedIOException ? error.getCause() : error);
	}

	@Override
	public void onClose(HubConnection connection) {
		session.onClose(nio);
	}

	/** An event that fails closes the connection */
	private void run(Event event) {
		try {
			event.run();
		} catch (Exception e) {
			logDebug("Closing "+nio, e);
			session.onError(nio, e);
			nio.close();
		}
	}
}
