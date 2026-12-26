create table profiles(id uuid primary key references auth.users on delete cascade,email text,role text not null default 'anggota' check(role in('admin','anggota')));
create table anggota(id uuid primary key default gen_random_uuid(),user_id uuid,nia text unique,nama text not null,tempat_lahir text,tanggal_lahir date,jk text check(jk in('L','P')),alamat text,whatsapp text,email text unique,sekolah text,kelas text,pangkalan text,gudep text,foto text,tgl_gabung date,angkatan text,status text not null default 'Menunggu' check(status in('Menunggu','Aktif','Nonaktif','Alumni')));
create table anggota_nik(anggota_id uuid primary key references anggota on delete cascade,nik text not null check(nik~'^[0-9]{16}$'));
create table pengajuan(id uuid primary key default gen_random_uuid(),anggota_id uuid not null references anggota on delete cascade,perubahan jsonb not null,status text not null default 'Menunggu',waktu timestamptz default now());
create table kegiatan(id uuid primary key default gen_random_uuid(),judul text not null,tanggal date,tempat text,keterangan text);
create table pelatihan(like kegiatan including all);
create table pengumuman(id uuid primary key default gen_random_uuid(),judul text not null,tanggal date default current_date,isi text);
create table prestasi(id uuid primary key default gen_random_uuid(),anggota_id uuid references anggota on delete cascade,judul text not null,tingkat text,tanggal date);
create table dokumen(id uuid primary key default gen_random_uuid(),judul text not null,anggota_id uuid references anggota on delete cascade,path text);
create table riwayat(id uuid primary key default gen_random_uuid(),anggota_id uuid references anggota on delete cascade,status text,waktu timestamptz default now());
create table audit_log(id bigint generated always as identity primary key,waktu timestamptz default now(),user_id uuid,aksi text,tabel text,data jsonb);

create function is_admin() returns boolean language sql stable security definer set search_path=public as $$select exists(select 1 from profiles where id=auth.uid() and role='admin')$$;
create function my_id() returns uuid language sql stable security definer set search_path=public as $$select id from anggota where user_id=auth.uid()$$;

-- akun hanya tertaut ke data anggota jika emailnya sudah dikonfirmasi
create function link_anggota() returns trigger language plpgsql security definer set search_path=public as $$begin
 new.email=nullif(lower(trim(new.email)),'');
 new.user_id=(select id from auth.users where lower(email)=new.email and email_confirmed_at is not null limit 1);
 return new; end$$;
create trigger t_link before insert or update on anggota for each row execute function link_anggota();
create function on_user() returns trigger language plpgsql security definer set search_path=public as $$begin
 insert into profiles(id,email) values(new.id,new.email) on conflict(id) do update set email=excluded.email;
 if new.email_confirmed_at is not null then update anggota set email=email where email=lower(new.email); end if;
 return new; end$$;
create trigger t_user after insert or update of email,email_confirmed_at on auth.users for each row execute function on_user();

create function catat_riwayat() returns trigger language plpgsql security definer set search_path=public as $$begin
 if tg_op='INSERT' or new.status is distinct from old.status then insert into riwayat(anggota_id,status) values(new.id,new.status); end if;
 return new; end$$;
create trigger t_riwayat after insert or update on anggota for each row execute function catat_riwayat();
create function audit() returns trigger language plpgsql security definer set search_path=public as $$declare d jsonb;begin
 if tg_op='DELETE' then d=to_jsonb(old); else d=to_jsonb(new); end if;
 insert into audit_log(user_id,aksi,tabel,data) values(auth.uid(),tg_op,tg_table_name,d-'nik');
 return null; end$$;

do $$declare t text;begin
 foreach t in array array['profiles','anggota','anggota_nik','pengajuan','kegiatan','pelatihan','pengumuman','prestasi','dokumen','riwayat','audit_log'] loop
  execute format('alter table %I enable row level security',t);
  execute format('revoke all on %I from anon,authenticated',t);
  execute format('grant select on %I to authenticated',t);
  if t not in('profiles','riwayat','audit_log') then
   execute format('grant insert,update,delete on %I to authenticated',t);
   execute format('create policy adm on %I for all to authenticated using(is_admin()) with check(is_admin())',t);
   execute format('create trigger t_audit after insert or update or delete on %I for each row execute function audit()',t);
  end if;
 end loop;end$$;
create policy p1 on profiles for select to authenticated using(id=auth.uid() or is_admin());
create policy a1 on anggota for select to authenticated using(user_id=auth.uid());
create policy g1 on pengajuan for select to authenticated using(anggota_id=my_id());
create policy g2 on pengajuan for insert to authenticated with check(anggota_id=my_id() and status='Menunggu');
create policy k1 on kegiatan for select to authenticated using(my_id() is not null);
create policy k2 on pelatihan for select to authenticated using(my_id() is not null);
create policy k3 on pengumuman for select to authenticated using(my_id() is not null);
create policy s1 on prestasi for select to authenticated using(anggota_id=my_id());
create policy d1 on dokumen for select to authenticated using(anggota_id=my_id() or (anggota_id is null and my_id() is not null));
create policy r1 on riwayat for select to authenticated using(anggota_id=my_id() or is_admin());
create policy l1 on audit_log for select to authenticated using(is_admin());

insert into storage.buckets(id,name,public) values('berkas','berkas',false);
create policy f1 on storage.objects for all to authenticated using(bucket_id='berkas' and is_admin()) with check(bucket_id='berkas' and is_admin());
create policy f2 on storage.objects for select to authenticated using(bucket_id='berkas' and ((storage.foldername(name))[1]=my_id()::text or ((storage.foldername(name))[1]='umum' and my_id() is not null)));
