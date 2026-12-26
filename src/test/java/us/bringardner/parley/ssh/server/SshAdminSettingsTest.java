package us.bringardner.parley.ssh.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.ssh.client.ClientSession;
import us.bringardner.parley.ssh.client.HostKeyVerifiers;
import us.bringardner.parley.ssh.client.PasswordAuth;
import us.bringardner.parley.ssh.client.SshClient;
import us.bringardner.parley.ssh.sftp.SftpClient;

/** SshServer configured from settings, as parley-server-admin does it. */
public class SshAdminSettingsTest {

	@TempDir
	File dir;

	private SshServer server;

	@AfterEach
	public void stop() throws Exception {
		if( server != null ) {
			server.stop(5000, false);
		}
	}

	@Test
	public void startsFromAppliedSettingsWithLoginsAndSftp() throws Exception {
		File hostKeys = new File(dir, "keys");
		File homes = new File(dir, "home");
		assertTrue(hostKeys.mkdirs() && new File(homes, "tony").mkdirs());
		int port;
		try (ServerSocket s = new ServerSocket(0)) {
			port = s.getLocalPort();
		}
		server = new SshServer(1);
		server.setUserRegistry(new TestUsers());
		server.setDataStore(us.bringardner.parley.files.FileSourceFactory.fileProxyFactory.createFileSource(homes.getAbsolutePath()));
		Map<String, String> values = new LinkedHashMap<String, String>();
		values.put("parley.ssh.port", String.valueOf(port));
		values.put("parley.ssh.hostKeyDir", hostKeys.getAbsolutePath());
		values.put("parley.ssh.homes", homes.getAbsolutePath());
		values.put("parley.ssh.shellFactory", "none");
		server.applySettings(values);
		server.startAndWait(10000);

		assertEquals(port, server.getPort());
		assertTrue(hostKeys.list().length > 0, "host keys made in the folder given");
		SshClient client = new SshClient();
		try {
			client.setHostKeyVerifier(HostKeyVerifiers.acceptAll());
			ClientSession session = client.connectAndWait("localhost", port);
			session.authenticateAndWait("tony", new PasswordAuth(TestUsers.PASSWORD));
			try (SftpClient sftp = SftpClient.open(session);
					OutputStream out = sftp.write("/a.txt", false)) {
				out.write('a');
			}
		} finally {
			client.close();
		}
		assertTrue(new File(homes, "tony/a.txt").isFile(), "SFTP writes into the home folder given");
	}

	@Test
	public void theSettingsAreDescribed() throws Exception {
		server = new SshServer(1);
		Map<String, String> found = new LinkedHashMap<String, String>();
		for (SettingDescriptor d : server.getSettingDescriptors()) {
			found.put(d.getKey(), d.getLabel());
		}
		for (String key : new String[] {"hostKeyDir", "homes", "trustedUserCaKeys", "revokedKeys", "shellCommand", "shellFactory"}) {
			assertTrue(found.containsKey(key), key);
		}
	}
}
