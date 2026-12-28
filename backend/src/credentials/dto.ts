import { Transform } from 'class-transformer';
import { IsIn, IsNotEmpty, IsOptional, IsString, IsUUID, Matches, MaxLength, ValidateIf } from 'class-validator';
import { KEY_MAX } from '../auth/dto.js';

const trim = ({ value }: { value: unknown }) => (typeof value === 'string' ? value.trim() : value);

/** AES-GCM output of the browser, "v1.<iv>.<ciphertext>" in base64 (see schema.prisma). */
const CIPHERTEXT = /^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$/;
const IsCiphertext = () => Matches(CIPHERTEXT, { message: ({ property }) => `${property} must be a v1 ciphertext` });

export const PASSWORD_MAX = 4096;
export const NOTES_MAX = 65536;

// undefined = leave unchanged; null = clear (only for the optional fields).
const present = (_: object, value: unknown) => value !== undefined;
const notNull = (_: object, value: unknown) => value !== undefined && value !== null;

/**
 * A new credential. The browser makes a random item key, encrypts password and notes with it, and
 * locks the item key with the vault key. Title, username and url stay plain (decision 0012).
 */
export class CreateCredentialDto {
  @Transform(trim) @IsString() @IsNotEmpty() @MaxLength(200) title!: string;
  @IsOptional() @Transform(trim) @IsString() @MaxLength(200) username?: string | null;
  @IsOptional() @Transform(trim) @IsString() @MaxLength(2048) url?: string | null;
  @IsString() @IsCiphertext() @MaxLength(KEY_MAX) encryptedItemKey!: string;
  @IsString() @IsCiphertext() @MaxLength(PASSWORD_MAX) encryptedPassword!: string;
  @IsOptional() @IsString() @IsCiphertext() @MaxLength(NOTES_MAX) encryptedNotes?: string | null;
}

/** Partial change. The item key never changes: it would cut off everyone who holds it through a share. */
export class UpdateCredentialDto {
  @ValidateIf(present) @Transform(trim) @IsString() @IsNotEmpty() @MaxLength(200) title?: string;
  @ValidateIf(notNull) @Transform(trim) @IsString() @MaxLength(200) username?: string | null;
  @ValidateIf(notNull) @Transform(trim) @IsString() @MaxLength(2048) url?: string | null;
  @ValidateIf(present) @IsString() @IsCiphertext() @MaxLength(PASSWORD_MAX) encryptedPassword?: string;
  @ValidateIf(notNull) @IsString() @IsCiphertext() @MaxLength(NOTES_MAX) encryptedNotes?: string | null;
}

/** The new password after it was changed at the service (decision 0010), encrypted with the same item key. */
export class RotateCredentialDto {
  @IsString() @IsCiphertext() @MaxLength(PASSWORD_MAX) encryptedPassword!: string;
}

/** Individual access uses EDITOR (may change it) or VIEWER (may read it); never OWNER. */
export class ShareAccessDto {
  @IsIn(['EDITOR', 'VIEWER']) accessLevel!: 'EDITOR' | 'VIEWER';
}

/** The item key, unlocked in the sharer's browser and locked again with the recipient's public key (RSA-OAEP). */
export class ShareCredentialDto extends ShareAccessDto {
  @IsUUID() userId!: string;
  @IsString() @IsNotEmpty() @MaxLength(KEY_MAX) encryptedItemKey!: string;
}
