package com.slivaworld.bridge;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.bukkit.Bukkit;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

public final class SlivaWorldBridge extends JavaPlugin {
    private HttpClient http;
    private String baseUrl;
    private String token;
    private BukkitTask pollTask;
    private final AtomicBoolean polling = new AtomicBoolean(false);

    @Override
    public void onEnable() {
        saveDefaultConfig();
        baseUrl = getConfig().getString("api.base-url", "").replaceAll("/+$", "");
        token = getConfig().getString("api.token", "");
        if (baseUrl.isBlank() || token.length() < 32 || token.startsWith("CHANGE_ME")) {
            getLogger().severe("Configure api.base-url and a strong api.token in plugins/SlivaWorldBridge/config.yml. Bridge remains offline.");
        } else {
            http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
            int interval = Math.max(2, getConfig().getInt("api.poll-interval-seconds", 3));
            pollTask = Bukkit.getScheduler().runTaskTimerAsynchronously(this, this::poll, 20L, interval * 20L);
            getLogger().info("Bridge polling enabled. Waiting for the store API.");
        }
        getCommand("swbridge").setExecutor((sender, command, label, args) -> {
            sender.sendMessage("§6SlivaWorldBridge §7v" + getDescription().getVersion());
            sender.sendMessage("§7Connection: " + (http == null ? "§cNOT CONFIGURED" : "§ePOLLING API"));
            sender.sendMessage("§7Server: §f" + Bukkit.getName() + " / " + Bukkit.getBukkitVersion());
            return true;
        });
    }

    private void poll() {
        if (!polling.compareAndSet(false, true)) return;
        try {
            JsonObject heartbeat = new JsonObject();
            heartbeat.addProperty("serverName", Bukkit.getName());
            heartbeat.addProperty("minecraftVersion", Bukkit.getMinecraftVersion());
            heartbeat.addProperty("onlinePlayers", Bukkit.getOnlinePlayers().size());
            heartbeat.addProperty("maxPlayers", Bukkit.getMaxPlayers());
            send("POST", "/api/bridge/heartbeat", heartbeat.toString());

            HttpResponse<String> response = send("GET", "/api/bridge/poll", null);
            if (response.statusCode() != 200 || response.body() == null || response.body().isBlank()) return;
            JsonObject body = JsonParser.parseString(response.body()).getAsJsonObject();
            if (!body.has("task") || body.get("task").isJsonNull()) return;
            JsonObject task = body.getAsJsonObject("task");
            String id = task.get("id").getAsString();
            String type = task.get("type").getAsString();
            String payload = task.has("payload") ? task.getAsJsonObject("payload").toString() : "{}";
            if (!"console_command".equals(type)) {
                report(id, false, "Unsupported task type: " + type);
                return;
            }
            JsonObject data = JsonParser.parseString(payload).getAsJsonObject();
            String command = data.has("command") ? data.get("command").getAsString().trim() : "";
            if (command.isBlank() || command.length() > 240) {
                report(id, false, "Invalid command");
                return;
            }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    ConsoleCommandSender console = Bukkit.getConsoleSender();
                    boolean accepted = Bukkit.dispatchCommand(console, command);
                    reportAsync(id, accepted, accepted ? "Command dispatched" : "Command was not accepted");
                } catch (Exception ex) {
                    reportAsync(id, false, ex.getClass().getSimpleName() + ": " + ex.getMessage());
                }
            });
        } catch (Exception ex) {
            getLogger().fine("API poll failed: " + ex.getMessage());
        } finally {
            polling.set(false);
        }
    }

    private void reportAsync(String id, boolean ok, String message) {
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> report(id, ok, message));
    }

    private void report(String id, boolean ok, String message) {
        JsonObject result = new JsonObject();
        result.addProperty("success", ok);
        result.addProperty("message", message == null ? "" : message);
        try {
            send("POST", "/api/bridge/tasks/" + id + "/result", result.toString());
        } catch (Exception ex) {
            getLogger().warning("Could not report task result " + id + ": " + ex.getMessage());
        }
    }

    private HttpResponse<String> send(String method, String route, String body) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + route))
                .timeout(Duration.ofSeconds(12))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json");
        if ("GET".equals(method)) builder.GET();
        else builder.header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body == null ? "{}" : body));
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Override
    public void onDisable() {
        if (pollTask != null) pollTask.cancel();
        getLogger().info("SlivaWorldBridge disabled.");
    }
}
