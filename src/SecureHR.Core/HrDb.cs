using Microsoft.EntityFrameworkCore;

namespace SecureHR.Core;

public class HrDb(DbContextOptions<HrDb> options) : DbContext(options)
{
    public DbSet<Employee> Employees => Set<Employee>();
    public DbSet<SensitiveRecord> Sensitive => Set<SensitiveRecord>();
    public DbSet<LeaveRequest> Leave => Set<LeaveRequest>();
    public DbSet<HrDocument> Documents => Set<HrDocument>();
    public DbSet<AuditEvent> Audit => Set<AuditEvent>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Employee>(e =>
        {
            // Employee ids are HR's own numbers, not database-generated. SQLite didn't mind; Azure SQL's IDENTITY did (episode 17).
            e.Property(x => x.Id).ValueGeneratedNever();
            e.HasIndex(x => x.Upn).IsUnique();
            e.Property(x => x.Upn).HasMaxLength(200);
            e.Property(x => x.Name).HasMaxLength(200);
        });
        b.Entity<SensitiveRecord>(e =>
        {
            e.HasKey(x => x.EmployeeId);
            e.Property(x => x.EmployeeId).ValueGeneratedNever();
            e.Property(x => x.KeyId).HasMaxLength(300);
        });
        b.Entity<LeaveRequest>().Property(x => x.Status).HasConversion<string>().HasMaxLength(20);
        b.Entity<AuditEvent>(e =>
        {
            e.HasIndex(x => x.At);
            e.Property(x => x.Action).HasMaxLength(60);
        });

        // SQLite can't order or compare DateTimeOffset; store ticks there. Azure SQL keeps the real type.
        if (Database.IsSqlite())
        {
            b.Entity<AuditEvent>().Property(x => x.At).HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
            b.Entity<LeaveRequest>().Property(x => x.RequestedAt).HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
            b.Entity<HrDocument>().Property(x => x.UploadedAt).HasConversion(v => v.UtcTicks, v => new DateTimeOffset(v, TimeSpan.Zero));
        }
    }
}
