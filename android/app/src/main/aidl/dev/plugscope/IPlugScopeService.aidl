package dev.plugscope;

import dev.plugscope.IJobCallback;

// Runs as the shell user inside the process Shizuku starts for this app.
interface IPlugScopeService {
    // Transaction code Shizuku uses to stop a user service.
    void destroy() = 16777114;

    int uid() = 1;

    // Exchanges one JSON command with the exteraGram dev server socket; returns the JSON reply.
    String devServer(String requestJson, int timeoutMs) = 2;

    // Absolute paths of plugin files found on shared storage.
    String[] findPluginFiles() = 3;

    ParcelFileDescriptor openFile(String path) = 4;

    String guestVersion() = 5;

    void installGuest(in ParcelFileDescriptor kernel, in ParcelFileDescriptor initrd, String version) = 6;

    // Boots the guest with the job appended to its initramfs; blocks until the VM stops.
    int runJob(in ParcelFileDescriptor job, int memoryMib, int timeoutSec, IJobCallback callback) = 7;

    void cancelJob() = 8;

    String vmInfo() = 9;

    // Runs a fixed maintenance command: "unfreeze <pkg>", "launch <pkg>", "return <component>".
    String control(String action, String argument) = 10;

    String[] listDir(String path) = 11;
}
