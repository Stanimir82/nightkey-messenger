using Microsoft.EntityFrameworkCore;
using SecureMessenger.Server.Models;

namespace SecureMessenger.Server.Data;

public class MessengerDbContext : DbContext
{
    public MessengerDbContext(DbContextOptions<MessengerDbContext> options)
        : base(options)
    {
    }

    public DbSet<User> Users => Set<User>();
    public DbSet<LoginChallenge> LoginChallenges => Set<LoginChallenge>();
    public DbSet<EmailOtpChallenge> EmailOtpChallenges => Set<EmailOtpChallenge>();
    public DbSet<Message> Messages => Set<Message>();
    public DbSet<AttachmentBlob> AttachmentBlobs => Set<AttachmentBlob>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<User>()
            .HasIndex(u => u.Username)
            .IsUnique();

        modelBuilder.Entity<LoginChallenge>()
            .HasIndex(c => new { c.Username, c.Challenge });

        modelBuilder.Entity<LoginChallenge>()
            .HasIndex(c => c.ExpiresAt);

        // 2FA email кодове — бързо търсене по username и почистване по изтичане
        modelBuilder.Entity<EmailOtpChallenge>()
            .HasIndex(c => c.Username);

        modelBuilder.Entity<EmailOtpChallenge>()
            .HasIndex(c => c.ExpiresAt);

        // MessageId трябва да е уникален (deduplication)
        modelBuilder.Entity<Message>()
            .HasIndex(m => m.MessageId)
            .IsUnique();

        // Index за бързо извличане на недоставени съобщения за получател
        modelBuilder.Entity<Message>()
            .HasIndex(m => new { m.RecipientUsername, m.DeliveredAt });
            // Уникален FileId за deduplication
        modelBuilder.Entity<AttachmentBlob>()
            .HasIndex(a => a.FileId)
            .IsUnique();

        // Index за бързо извличане на attachments по получател
        modelBuilder.Entity<AttachmentBlob>()
            .HasIndex(a => new { a.RecipientUsername, a.DownloadedAt });
    }
}